use crate::error::CoreResult;
use crate::hotp::generate_hotp;
use crate::model::{OtpAccount, OtpType};
use crate::steam::generate_steam_otp;
use crate::totp::generate_totp;

pub fn generate_account_code(account: &OtpAccount, unix_time_seconds: u64) -> CoreResult<String> {
    account.validate()?;
    match account.token_type {
        OtpType::Totp => generate_totp(
            &account.secret,
            unix_time_seconds,
            account.period_seconds,
            account.digits,
            account.algorithm,
        ),
        OtpType::Hotp => generate_hotp(
            &account.secret,
            account.counter,
            account.digits,
            account.algorithm,
        ),
        OtpType::Steam => generate_steam_otp(&account.secret, unix_time_seconds),
    }
}

pub fn seconds_remaining(account: &OtpAccount, unix_time_seconds: u64) -> u64 {
    account.period_seconds - (unix_time_seconds % account.period_seconds)
}
