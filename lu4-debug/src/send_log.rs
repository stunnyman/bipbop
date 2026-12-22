use crate::{live::SendResult, session_log::timestamp};
use serde::Serialize;
use std::{
    fmt::Write as _,
    fs::{self, File},
    io::{self, Write as _},
    path::PathBuf,
};

pub(crate) struct SendLog {
    file: File,
    next_id: u64,
}

impl SendLog {
    pub(crate) fn open() -> io::Result<(Self, PathBuf)> {
        let root = std::env::var_os("LOCALAPPDATA")
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LOCALAPPDATA is unset"))?;
        let dir = PathBuf::from(root).join("PacketViewer").join("logs");
        fs::create_dir_all(&dir)?;
        let stamp = timestamp().replace(':', "-").replace(' ', "T");
        for suffix in 0.. {
            let path = dir.join(format!("send_{stamp}_{suffix}.jsonl"));
            match File::options().write(true).create_new(true).open(&path) {
                Ok(file) => return Ok((Self { file, next_id: 1 }, path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        unreachable!()
    }

    pub(crate) fn write(&mut self, mut attempt: Attempt) -> io::Result<()> {
        attempt.attempt_id = self.next_id;
        self.next_id += 1;
        let mut line = serde_json::to_string(&attempt).map_err(io::Error::other)?;
        line.push('\n');
        self.file.write_all(line.as_bytes())?;
        self.file.flush()
    }
}

#[derive(Default, Serialize)]
pub(crate) struct Attempt {
    ts: String,
    attempt_id: u64,
    direction: &'static str,
    opcode: Option<u8>,
    payload_len: usize,
    payload_hex: String,
    payload_truncated: bool,
    pub frame_len: Option<usize>,
    ok: bool,
    send_ret: Option<i32>,
    went: bool,
    pub dt_ms: f64,
    ack: Option<u32>,
    phase: Option<u32>,
    err: Option<u32>,
    pub trigger: Option<u32>,
    pub claimed_before: Option<u32>,
    pub claimed_after: Option<u32>,
    pub returned_before: Option<u32>,
    pub returned_after: Option<u32>,
    pub hook_timeouts: Option<u32>,
    pub reenter: Option<u32>,
    pub lockfail: Option<u32>,
    classification: &'static str,
    reason: String,
}

impl Attempt {
    pub(crate) fn new(payload: &[u8]) -> Self {
        let captured = &payload[..payload.len().min(crate::frame::MAX - 2)];
        let mut payload_hex = String::with_capacity(captured.len() * 2);
        for byte in captured {
            write!(payload_hex, "{byte:02x}").expect("writing to String cannot fail");
        }
        Self {
            ts: timestamp().replace(' ', "T"),
            direction: "c2s",
            opcode: payload.first().copied(),
            payload_len: payload.len(),
            payload_hex,
            payload_truncated: captured.len() != payload.len(),
            classification: "error",
            ..Self::default()
        }
    }

    pub(crate) fn failed(&mut self, reason: &str) {
        self.reason = reason.to_owned();
    }

    pub(crate) fn finish(&mut self, result: &SendResult) {
        self.ok = result.ok;
        self.send_ret = Some(result.send_ret);
        self.went = result.went;
        self.dt_ms = result.dt_ms;
        self.ack = Some(result.ack);
        self.phase = Some(result.phase);
        self.err = Some(result.err);
        let advanced = |before: Option<u32>, after: Option<u32>| {
            before
                .zip(after)
                .map(|(before, after)| after.wrapping_sub(before) != 0)
        };
        let claimed = advanced(self.claimed_before, self.claimed_after);
        let returned = advanced(self.returned_before, self.returned_after);
        let full_return =
            self.frame_len.is_some() && self.frame_len == usize::try_from(result.send_ret).ok();
        let (classification, reason) =
            if claimed == Some(true) && returned == Some(true) && result.went && full_return {
                (
                    "real_send",
                    "Hook claimed the trigger and ws2_32!send returned the full frame length",
                )
            } else if result.ack == 5 || result.err != 0 || (result.went && !full_return) {
                (
                    "hook_reject",
                    "Hook reported an error or send returned an incomplete frame",
                )
            } else if claimed == Some(false)
                && self.trigger == Some(1)
                && !result.went
                && result.dt_ms >= crate::config::ACK_TIMEOUT_S * 1000.0
            {
                (
                    "pseudo_timeout_no_capture",
                    "Timed out with trigger still set and no hook claim",
                )
            } else if claimed == Some(true) && returned == Some(false) && !result.went {
                (
                    "pseudo_capture_no_return",
                    "Hook claimed the trigger without a recorded send return",
                )
            } else {
                ("error", "Hook telemetry is incomplete or inconsistent")
            };
        self.classification = classification;
        self.reason = reason.to_owned();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_send_results() {
        let mut attempt = Attempt {
            frame_len: Some(4),
            trigger: Some(1),
            claimed_before: Some(u32::MAX),
            claimed_after: Some(u32::MAX),
            returned_before: Some(7),
            returned_after: Some(7),
            ..Attempt::new(&[0x39, 0])
        };
        let mut result = SendResult {
            dt_ms: 5000.0,
            ..SendResult::default()
        };
        attempt.finish(&result);
        assert_eq!(attempt.classification, "pseudo_timeout_no_capture");

        attempt.trigger = Some(0);
        attempt.claimed_after = Some(0);
        attempt.finish(&result);
        assert_eq!(attempt.classification, "pseudo_capture_no_return");

        result.ack = 5;
        attempt.finish(&result);
        assert_eq!(attempt.classification, "hook_reject");

        result.ack = 0;
        result.went = true;
        result.send_ret = 4;
        result.ok = true;
        attempt.returned_after = Some(8);
        attempt.finish(&result);
        assert_eq!(attempt.classification, "real_send");

        attempt.claimed_after = None;
        attempt.finish(&result);
        assert_eq!(attempt.classification, "error");

        result.send_ret = -1;
        result.ok = false;
        attempt.finish(&result);
        assert_eq!(attempt.classification, "hook_reject");
    }

    #[test]
    fn serializes_error_as_one_jsonl_record() {
        let mut attempt = Attempt::new(&[0x39, 0, 0xff]);
        attempt.attempt_id = 1;
        attempt.failed("driver error\nsecond line");
        let line = serde_json::to_string(&attempt).unwrap() + "\n";
        assert_eq!(line.lines().count(), 1);
        let row: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert!(row["ts"].as_str().unwrap().contains('T'));
        assert_eq!(row["attempt_id"], 1);
        assert_eq!(row["direction"], "c2s");
        assert_eq!(row["opcode"], 0x39);
        assert_eq!(row["payload_len"], 3);
        assert_eq!(row["payload_hex"], "3900ff");
        assert_eq!(row["payload_truncated"], false);
        assert_eq!(row["ok"], false);
        assert_eq!(row["went"], false);
        for key in [
            "frame_len",
            "send_ret",
            "ack",
            "phase",
            "err",
            "trigger",
            "claimed_before",
            "claimed_after",
            "returned_before",
            "returned_after",
            "hook_timeouts",
            "reenter",
            "lockfail",
        ] {
            assert_eq!(row.get(key), Some(&serde_json::Value::Null), "{key}");
        }
        assert_eq!(row["classification"], "error");
        assert_eq!(row["reason"], "driver error\nsecond line");
    }
}
