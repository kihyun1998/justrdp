pub(crate) const RANDOM_BITS: [u8; 16] = [
    0x9B, 0x03, 0xE8, 0x51, 0x2C, 0xF7, 0x66, 0x1D, 0xA4, 0x70, 0x3F, 0xC9, 0x15, 0x82, 0xDE, 0x4B,
];

/// `cookie` and `error` select which `LogonFields` are present; the flags follow from them,
/// so a body can never claim a field it does not carry by accident.
pub(crate) fn extended_body(
    cookie: Option<(u32, u32, [u8; 16])>,
    error: Option<(u32, u32)>,
) -> Vec<u8> {
    const INFOTYPE_LOGON_EXTENDED_INFO: u32 = 3;
    const LOGON_EX_AUTORECONNECTCOOKIE: u32 = 1;
    const LOGON_EX_LOGONERRORS: u32 = 2;
    const ARC_SC_PRIVATE_PACKET_LEN: u32 = 28;
    const LOGON_ERRORS_INFO_LEN: u32 = 8;
    const PAD_LEN: usize = 570;

    let mut fields: Vec<u8> = Vec::new();
    let mut flags = 0;
    if let Some((version, logon_id, random_bits)) = cookie {
        flags |= LOGON_EX_AUTORECONNECTCOOKIE;
        for field in [
            ARC_SC_PRIVATE_PACKET_LEN,
            ARC_SC_PRIVATE_PACKET_LEN,
            version,
            logon_id,
        ] {
            fields.extend_from_slice(&field.to_le_bytes());
        }
        fields.extend_from_slice(&random_bits);
    }
    if let Some((notification_type, notification_data)) = error {
        flags |= LOGON_EX_LOGONERRORS;
        for field in [LOGON_ERRORS_INFO_LEN, notification_type, notification_data] {
            fields.extend_from_slice(&field.to_le_bytes());
        }
    }
    let length = (6 + fields.len()) as u16;
    let mut out = INFOTYPE_LOGON_EXTENDED_INFO.to_le_bytes().to_vec();
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&fields);
    out.extend_from_slice(&[0; PAD_LEN]);
    out
}
