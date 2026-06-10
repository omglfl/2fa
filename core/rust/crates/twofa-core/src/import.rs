use crate::model::{OtpAccount, OtpType};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtpImportPlan {
    Ready {
        accounts_to_upsert: Vec<OtpAccount>,
        imported_count: usize,
    },
    DuplicateSecret {
        imported_accounts: Vec<OtpAccount>,
        duplicate_count: usize,
    },
}

pub fn plan_otp_import(
    existing_accounts: &[OtpAccount],
    imported_accounts: &[OtpAccount],
    overwrite_existing: bool,
    preserve_imported_state: bool,
    now_epoch_seconds: u64,
) -> OtpImportPlan {
    let existing_by_id = existing_accounts
        .iter()
        .map(|account| (account.id.as_str(), account))
        .collect::<HashMap<_, _>>();
    let existing_by_secret = existing_accounts
        .iter()
        .map(|account| (account.secret_hash_hex(), account))
        .collect::<HashMap<_, _>>();
    let duplicate_secrets = imported_accounts
        .iter()
        .map(OtpAccount::secret_hash_hex)
        .filter(|secret_hash| existing_by_secret.contains_key(secret_hash))
        .collect::<HashSet<_>>();

    if !duplicate_secrets.is_empty() && !overwrite_existing {
        return OtpImportPlan::DuplicateSecret {
            imported_accounts: imported_accounts.to_vec(),
            duplicate_count: duplicate_secrets.len(),
        };
    }

    let mut existing_keys = existing_accounts
        .iter()
        .map(deduplication_key)
        .collect::<HashSet<_>>();
    let mut existing_ids = existing_accounts
        .iter()
        .map(|account| account.id.clone())
        .collect::<HashSet<_>>();
    let mut processed_secret_hashes = HashSet::new();
    let mut accounts_to_upsert = Vec::new();

    for imported in imported_accounts {
        let secret_hash = imported.secret_hash_hex();
        if !processed_secret_hashes.insert(secret_hash.clone()) {
            continue;
        }

        if let Some(existing) = existing_by_secret
            .get(&secret_hash)
            .copied()
            .or_else(|| existing_by_id.get(imported.id.as_str()).copied())
        {
            let replacement = if preserve_imported_state {
                OtpAccount {
                    id: existing.id.clone(),
                    ..imported.clone()
                }
            } else {
                OtpAccount {
                    id: existing.id.clone(),
                    counter: import_counter(existing, imported),
                    favorite: existing.favorite,
                    sort_index: existing.sort_index,
                    created_at_epoch_seconds: existing.created_at_epoch_seconds,
                    updated_at_epoch_seconds: now_epoch_seconds,
                    ..imported.clone()
                }
            };
            accounts_to_upsert.push(replacement);
            continue;
        }

        let key = deduplication_key(imported);
        if existing_keys.insert(key) {
            let account = if existing_ids.insert(imported.id.clone()) {
                imported.clone()
            } else {
                OtpAccount {
                    id: Uuid::new_v4().to_string(),
                    ..imported.clone()
                }
            };
            accounts_to_upsert.push(account);
        }
    }

    OtpImportPlan::Ready {
        imported_count: accounts_to_upsert.len(),
        accounts_to_upsert,
    }
}

pub fn deduplication_key(account: &OtpAccount) -> String {
    [
        account.issuer.trim().to_ascii_lowercase(),
        account.account_name.trim().to_ascii_lowercase(),
        token_type_name(account.token_type).to_string(),
        account.secret_hash_hex(),
    ]
    .join("\u{1f}")
}

fn import_counter(existing: &OtpAccount, imported: &OtpAccount) -> u64 {
    if existing.token_type == OtpType::Hotp && imported.token_type == OtpType::Hotp {
        existing.counter.max(imported.counter)
    } else {
        imported.counter
    }
}

fn token_type_name(value: OtpType) -> &'static str {
    match value {
        OtpType::Totp => "TOTP",
        OtpType::Hotp => "HOTP",
        OtpType::Steam => "STEAM",
    }
}
