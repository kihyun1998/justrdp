pub(crate) const LOAD_BALANCE_INFO: u32 = 0x0000_0002;
pub(crate) const USERNAME: u32 = 0x0000_0004;
pub(crate) const PASSWORD: u32 = 0x0000_0010;

pub(crate) fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

pub(crate) fn packet(
    session_id: u32,
    other_flags: u32,
    fields_in_wire_order: &[(u32, Vec<u8>)],
) -> Vec<u8> {
    let redir_flags = fields_in_wire_order
        .iter()
        .fold(other_flags, |all, (flag, _)| all | flag);
    let mut out = vec![0x00, 0x04, 0, 0];
    out.extend_from_slice(&session_id.to_le_bytes());
    out.extend_from_slice(&redir_flags.to_le_bytes());
    for (_, field) in fields_in_wire_order {
        out.extend_from_slice(&(field.len() as u32).to_le_bytes());
        out.extend_from_slice(field);
    }
    out.extend_from_slice(&[0; 8]);
    let length = (out.len() as u16).to_le_bytes();
    out[2..4].copy_from_slice(&length);
    out
}

pub(crate) fn enhanced(packet: &[u8]) -> Vec<u8> {
    let mut out = ((packet.len() + 9) as u16).to_le_bytes().to_vec();
    out.extend_from_slice(&[0x1A, 0x00, 0xEA, 0x03, 0x00, 0x00]);
    out.extend_from_slice(packet);
    out.push(0);
    out
}
