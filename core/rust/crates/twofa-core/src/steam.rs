use crate::error::CoreResult;
use crate::hotp::generate_hotp_truncated_integer;
use crate::model::OtpAlgorithm;

const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";

pub fn generate_steam_otp(secret: &[u8], unix_time_seconds: u64) -> CoreResult<String> {
    let counter = unix_time_seconds / 30;
    let mut value = generate_hotp_truncated_integer(secret, counter, OtpAlgorithm::Sha1)?;
    let mut output = String::with_capacity(5);
    for _ in 0..5 {
        let index = (value % STEAM_ALPHABET.len() as u32) as usize;
        output.push(STEAM_ALPHABET[index] as char);
        value /= STEAM_ALPHABET.len() as u32;
    }
    Ok(output)
}
