use crate::error::{CoreError, CoreResult};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OtpType {
    Totp,
    Hotp,
    Steam,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpAccount {
    pub id: String,
    pub issuer: String,
    pub account_name: String,
    pub secret: Vec<u8>,
    pub token_type: OtpType,
    pub algorithm: OtpAlgorithm,
    pub digits: u32,
    pub period_seconds: u64,
    pub counter: u64,
    pub favorite: bool,
    pub sort_index: i32,
    pub created_at_epoch_seconds: u64,
    pub updated_at_epoch_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpAccountInput {
    pub issuer: String,
    pub account_name: String,
    pub secret: Vec<u8>,
    pub token_type: OtpType,
    pub algorithm: OtpAlgorithm,
    pub digits: u32,
    pub period_seconds: u64,
    pub counter: u64,
}

impl OtpAccount {
    pub fn new(input: OtpAccountInput) -> CoreResult<Self> {
        Self::new_with_metadata(input, OtpAccountMetadata::default())
    }

    pub fn new_with_metadata(
        input: OtpAccountInput,
        metadata: OtpAccountMetadata,
    ) -> CoreResult<Self> {
        let account = Self {
            id: metadata.id,
            issuer: input.issuer.trim().to_string(),
            account_name: input.account_name.trim().to_string(),
            secret: input.secret,
            token_type: input.token_type,
            algorithm: input.algorithm,
            digits: input.digits,
            period_seconds: input.period_seconds,
            counter: input.counter,
            favorite: metadata.favorite,
            sort_index: metadata.sort_index,
            created_at_epoch_seconds: metadata.created_at_epoch_seconds,
            updated_at_epoch_seconds: metadata.updated_at_epoch_seconds,
        };
        account.validate()?;
        Ok(account)
    }

    pub fn validate(&self) -> CoreResult<()> {
        if self.issuer.trim().is_empty() {
            return Err(CoreError::MissingIssuer);
        }
        if self.account_name.trim().is_empty() {
            return Err(CoreError::MissingAccount);
        }
        if self.secret.is_empty() {
            return Err(CoreError::EmptySecret);
        }
        match self.token_type {
            OtpType::Steam if self.digits != 5 => Err(CoreError::InvalidDigits),
            OtpType::Steam => Ok(()),
            _ if !(6..=8).contains(&self.digits) => Err(CoreError::InvalidDigits),
            _ => Ok(()),
        }?;
        if self.period_seconds < 10 {
            return Err(CoreError::InvalidPeriod);
        }
        Ok(())
    }

    pub fn secret_hash_hex(&self) -> String {
        Sha256::digest(&self.secret)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OtpAccountMetadata {
    pub id: String,
    pub favorite: bool,
    pub sort_index: i32,
    pub created_at_epoch_seconds: u64,
    pub updated_at_epoch_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedOtpTombstone {
    pub account_id: String,
    pub secret_hash: String,
    pub deleted_at_epoch_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VaultTombstoneType {
    Group,
    Url,
    Login,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedVaultTombstone {
    pub entity_type: VaultTombstoneType,
    pub entity_id: String,
    pub deleted_at_epoch_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultGroup {
    pub id: String,
    pub name: String,
    pub sort_index: i32,
    pub created_at_epoch_seconds: u64,
    pub updated_at_epoch_seconds: u64,
    pub deleted_at_epoch_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultGroupUrl {
    pub id: String,
    pub group_id: String,
    pub label: String,
    pub url: String,
    pub sort_index: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultLogin {
    pub id: String,
    pub group_id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub sort_index: i32,
    pub created_at_epoch_seconds: u64,
    pub updated_at_epoch_seconds: u64,
    pub deleted_at_epoch_seconds: Option<u64>,
    pub linked_otp_account_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultSyncSnapshot {
    pub groups: Vec<VaultGroup>,
    pub urls: Vec<VaultGroupUrl>,
    pub logins: Vec<VaultLogin>,
    pub deleted_tombstones: Vec<DeletedVaultTombstone>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WebDavSyncSnapshot {
    pub accounts: Vec<OtpAccount>,
    pub deleted_otp_tombstones: Vec<DeletedOtpTombstone>,
    pub vault: VaultSyncSnapshot,
}
