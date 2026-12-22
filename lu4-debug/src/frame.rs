pub const MAX: usize = 0xA00;

pub fn build_frame(payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    if !(1..=MAX - 2).contains(&payload.len()) {
        return Err("недопустимая длина данных");
    }
    let mut frame = ((payload.len() + 2) as u16).to_le_bytes().to_vec();
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub fn parse_frames(mut bytes: &[u8]) -> Result<Vec<&[u8]>, &'static str> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let hdr = bytes.get(..2).ok_or("неполный заголовок")?;
        let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
        if !(3..=MAX).contains(&len) || len > bytes.len() {
            return Err("ошибка длины кадра");
        }
        out.push(&bytes[2..len]);
        bytes = &bytes[len..];
    }
    Ok(out)
}

#[test]
fn boundaries() {
    assert!(parse_frames(&[2, 0]).is_err());
    assert!(parse_frames(&[3, 0, 9, 2, 0]).is_err());
    assert!(parse_frames(&[3, 0]).is_err());
    assert_eq!(parse_frames(&[3, 0, 9, 3, 0, 8]).unwrap(), [&[9], &[8]]);
    assert!(build_frame(&vec![1; MAX - 1]).is_err());
}

#[test]
fn round_trip_at_size_limits() {
    assert!(build_frame(&[]).is_err());
    let payload = vec![0xab; MAX - 2];
    let mut bytes = build_frame(&payload).unwrap();
    assert_eq!(bytes.len(), MAX);
    bytes.extend(build_frame(&[42]).unwrap());
    assert_eq!(parse_frames(&bytes).unwrap(), [payload.as_slice(), &[42]]);
}

#[test]
fn truncated_second_frame_rejects_the_whole_batch() {
    let bytes = [3, 0, 42, 5, 0, 1, 2, 3];
    for end in 4..bytes.len() {
        assert!(parse_frames(&bytes[..end]).is_err(), "end={end}");
    }
}
