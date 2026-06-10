use crate::error::{CoreError, CoreResult};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn encode_base32(bytes: &[u8]) -> CoreResult<String> {
    if bytes.is_empty() {
        return Err(CoreError::EmptySecret);
    }

    let mut output = String::new();
    let mut buffer = 0u32;
    let mut bits_left = 0u8;

    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits_left += 8;
        while bits_left >= 5 {
            let index = ((buffer >> (bits_left - 5)) & 0x1f) as usize;
            output.push(ALPHABET[index] as char);
            bits_left -= 5;
        }
    }

    if bits_left > 0 {
        let index = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        output.push(ALPHABET[index] as char);
    }

    while !output.len().is_multiple_of(8) {
        output.push('=');
    }

    Ok(output)
}

pub fn decode_base32(value: &str) -> CoreResult<Vec<u8>> {
    let normalized = value
        .trim()
        .chars()
        .filter(|char| !char.is_whitespace() && *char != '-')
        .collect::<String>()
        .trim_end_matches('=')
        .to_ascii_uppercase();

    if normalized.is_empty() {
        return Err(CoreError::EmptyBase32);
    }

    let mut output = Vec::new();
    let mut buffer = 0u32;
    let mut bits_left = 0u8;

    for byte in normalized.bytes() {
        let index = ALPHABET
            .iter()
            .position(|candidate| *candidate == byte)
            .ok_or(CoreError::InvalidBase32Character)? as u32;
        buffer = (buffer << 5) | index;
        bits_left += 5;
        if bits_left >= 8 {
            output.push(((buffer >> (bits_left - 8)) & 0xff) as u8);
            bits_left -= 8;
        }
    }

    if output.is_empty() {
        return Err(CoreError::InvalidBase32Character);
    }

    Ok(output)
}
