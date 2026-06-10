use crate::error::{CoreError, CoreResult};
use crate::hotp::generate_hotp;
use crate::model::OtpAlgorithm;

pub fn generate_totp(
    secret: &[u8],
    unix_time_seconds: u64,
    period_seconds: u64,
    digits: u32,
    algorithm: OtpAlgorithm,
) -> CoreResult<String> {
    if period_seconds < 10 {
        return Err(CoreError::InvalidPeriod);
    }
    let counter = unix_time_seconds / period_seconds;
    generate_hotp(secret, counter, digits, algorithm)
}
