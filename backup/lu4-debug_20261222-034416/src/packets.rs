use crate::frame::build_frame;

pub fn build_chat(message: &str) -> Result<Vec<u8>, &'static str> {
    let mut data = [0; 15];
    data[0] = 0x0E;
    if message.is_empty() {
        return Err("пустое сообщение");
    }
    if message.contains('\0') {
        return Err("нулевой символ завершает сообщение");
    }
    for (i, c) in message.encode_utf16().enumerate() {
        if i >= 7 {
            return Err("допустимо не более 7 кодовых единиц UTF-16");
        }
        data[1 + 2 * i..3 + 2 * i].copy_from_slice(&c.to_le_bytes());
    }
    build_frame(&data)
}

pub fn build_use_skill(id: u32) -> Vec<u8> {
    let mut data = [0; 10];
    data[0] = 0x39;
    data[1..5].copy_from_slice(&id.to_le_bytes());
    build_frame(&data).expect("фиксированный размер")
}

#[test]
fn fixtures() {
    assert_eq!(
        build_use_skill(1011),
        [12, 0, 57, 243, 3, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(&build_chat("Я").unwrap()[..5], &[17, 0, 14, 47, 4]);
    assert!(build_chat("123456😀").is_err());
    assert!(build_chat("a\0b").is_err());
    let chat = build_chat("12345😀").unwrap();
    assert_eq!(crate::actions::c2s(&chat[2..]), "Чат: 12345😀");
}
