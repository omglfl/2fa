use crate::error::{CoreError, CoreResult};
use crate::model::OtpAlgorithm;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

pub fn generate_hotp(
    secret: &[u8],
    counter: u64,
    digits: u32,
    algorithm: OtpAlgorithm,
) -> CoreResult<String> {
    if !(6..=8).contains(&digits) {
        return Err(CoreError::InvalidDigits);
    }
    let binary = generate_hotp_truncated_integer(secret, counter, algorithm)?;
    let modulus = 10u32.pow(digits);
    Ok(format!(
        "{:0width$}",
        binary % modulus,
        width = digits as usize
    ))
}

pub fn generate_hotp_truncated_integer(
    secret: &[u8],
    counter: u64,
    algorithm: OtpAlgorithm,
) -> CoreResult<u32> {
    if secret.is_empty() {
        return Err(CoreError::EmptySecret);
    }

    let counter_bytes = counter.to_be_bytes();
    let digest = match algorithm {
        OtpAlgorithm::Sha1 => hmac_sha1(secret, &counter_bytes)?,
        OtpAlgorithm::Sha256 => hmac_sha256(secret, &counter_bytes)?,
        OtpAlgorithm::Sha512 => hmac_sha512(secret, &counter_bytes)?,
    };
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    Ok(binary)
}

fn hmac_sha1(secret: &[u8], message: &[u8]) -> CoreResult<Vec<u8>> {
    let mut mac = HmacSha1::new_from_slice(secret).map_err(|_| CoreError::EmptySecret)?;
    mac.update(message);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha256(secret: &[u8], message: &[u8]) -> CoreResult<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| CoreError::EmptySecret)?;
    mac.update(message);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha512(secret: &[u8], message: &[u8]) -> CoreResult<Vec<u8>> {
    let mut mac = HmacSha512::new_from_slice(secret).map_err(|_| CoreError::EmptySecret)?;
    mac.update(message);
    Ok(mac.finalize().into_bytes().to_vec())
}
