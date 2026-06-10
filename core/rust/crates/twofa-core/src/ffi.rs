#[uniffi::export]
pub fn twofa_generate_otp_json(account_json: String, epoch_seconds: u64) -> String {
    crate::facade::twofa_generate_otp(&account_json, epoch_seconds)
}

#[uniffi::export]
pub fn twofa_seconds_remaining_json(account_json: String, epoch_seconds: u64) -> String {
    crate::facade::twofa_seconds_remaining(&account_json, epoch_seconds)
}
