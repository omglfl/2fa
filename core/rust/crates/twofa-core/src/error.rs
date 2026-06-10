use thiserror::Error;

pub type CoreResult<T> = Result<T, CoreError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("Base32 value must not be empty.")]
    EmptyBase32,
    #[error("Invalid Base32 character.")]
    InvalidBase32Character,
    #[error("Secret must not be empty.")]
    EmptySecret,
    #[error("Counter must not be negative.")]
    InvalidCounter,
    #[error("Digits must be between 6 and 8; Steam digits must be 5.")]
    InvalidDigits,
    #[error("Period must be at least 10 seconds.")]
    InvalidPeriod,
    #[error("Unix time must not be negative.")]
    InvalidTime,
    #[error("Invalid URI.")]
    InvalidUri,
    #[error("Invalid otpauth scheme.")]
    InvalidScheme,
    #[error("Unsupported OTP type.")]
    UnsupportedType,
    #[error("Missing secret.")]
    MissingSecret,
    #[error("Invalid secret.")]
    InvalidSecret,
    #[error("Missing issuer.")]
    MissingIssuer,
    #[error("Missing account.")]
    MissingAccount,
    #[error("Unsupported algorithm.")]
    UnsupportedAlgorithm,
    #[error("Missing counter.")]
    MissingCounter,
    #[error("Invalid Google Authenticator migration URI.")]
    InvalidGoogleMigrationUri,
    #[error("Unsupported Google Authenticator migration host.")]
    UnsupportedGoogleMigrationHost,
    #[error("Google Authenticator migration URI is missing data.")]
    MissingGoogleMigrationData,
    #[error("Google Authenticator migration data is invalid Base64.")]
    InvalidGoogleMigrationData,
    #[error("Google Authenticator migration payload has no accounts.")]
    EmptyGoogleMigrationPayload,
    #[error("Invalid protobuf payload.")]
    InvalidProtobuf,
    #[error("Backup password is too short.")]
    BackupPasswordTooShort,
    #[error("Backup file is not valid JSON.")]
    InvalidBackupJson,
    #[error("Unsupported backup format.")]
    UnsupportedBackupFormat,
    #[error("Unsupported backup version.")]
    UnsupportedBackupVersion,
    #[error("Unsupported backup KDF.")]
    UnsupportedBackupKdf,
    #[error("Unsupported backup cipher.")]
    UnsupportedBackupCipher,
    #[error("Backup password is wrong, or the backup is corrupted.")]
    InvalidBackupPasswordOrData,
    #[error("Plaintext backup format is unsupported.")]
    UnsupportedPlaintextFormat,
    #[error("Backup payload is invalid.")]
    InvalidBackupPayload,
    #[error("WebDAV URL is invalid.")]
    InvalidWebDavUrl,
}

impl CoreError {
    pub fn code(&self) -> &'static str {
        match self {
            CoreError::EmptyBase32 => "empty_base32",
            CoreError::InvalidBase32Character => "invalid_base32_character",
            CoreError::EmptySecret => "empty_secret",
            CoreError::InvalidCounter => "invalid_counter",
            CoreError::InvalidDigits => "invalid_digits",
            CoreError::InvalidPeriod => "invalid_period",
            CoreError::InvalidTime => "invalid_time",
            CoreError::InvalidUri => "invalid_uri",
            CoreError::InvalidScheme => "invalid_scheme",
            CoreError::UnsupportedType => "unsupported_type",
            CoreError::MissingSecret => "missing_secret",
            CoreError::InvalidSecret => "invalid_secret",
            CoreError::MissingIssuer => "missing_issuer",
            CoreError::MissingAccount => "missing_account",
            CoreError::UnsupportedAlgorithm => "unsupported_algorithm",
            CoreError::MissingCounter => "missing_counter",
            CoreError::InvalidGoogleMigrationUri => "invalid_google_migration_uri",
            CoreError::UnsupportedGoogleMigrationHost => "unsupported_google_migration_host",
            CoreError::MissingGoogleMigrationData => "missing_google_migration_data",
            CoreError::InvalidGoogleMigrationData => "invalid_google_migration_data",
            CoreError::EmptyGoogleMigrationPayload => "empty_google_migration_payload",
            CoreError::InvalidProtobuf => "invalid_protobuf",
            CoreError::BackupPasswordTooShort => "backup_password_too_short",
            CoreError::InvalidBackupJson => "invalid_backup_json",
            CoreError::UnsupportedBackupFormat => "unsupported_backup_format",
            CoreError::UnsupportedBackupVersion => "unsupported_backup_version",
            CoreError::UnsupportedBackupKdf => "unsupported_backup_kdf",
            CoreError::UnsupportedBackupCipher => "unsupported_backup_cipher",
            CoreError::InvalidBackupPasswordOrData => "invalid_backup_password_or_data",
            CoreError::UnsupportedPlaintextFormat => "unsupported_plaintext_format",
            CoreError::InvalidBackupPayload => "invalid_backup_payload",
            CoreError::InvalidWebDavUrl => "invalid_webdav_url",
        }
    }
}
