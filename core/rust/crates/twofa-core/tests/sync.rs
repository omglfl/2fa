use twofa_core::{
    build_webdav_conflicts, merge_webdav_snapshots, DeletedOtpTombstone, DeletedVaultTombstone,
    OtpAccount, OtpAccountInput, OtpAccountMetadata, OtpAlgorithm, OtpType, VaultGroup, VaultLogin,
    VaultSyncSnapshot, VaultTombstoneType, WebDavConflictChoice, WebDavConflictSelection,
    WebDavConflictType, WebDavSyncSnapshot,
};

#[test]
fn detects_conflicts_only_when_both_sides_changed_after_last_sync() {
    let local = WebDavSyncSnapshot {
        accounts: vec![otp_account("otp-1", "Example", "local@example.com", 20)],
        ..WebDavSyncSnapshot::default()
    };
    let remote = WebDavSyncSnapshot {
        accounts: vec![otp_account("otp-1", "Example", "remote@example.com", 30)],
        ..WebDavSyncSnapshot::default()
    };

    let conflicts = build_webdav_conflicts(&local, &remote, Some(10));

    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].key, "OTP:otp-1");
    assert_eq!(conflicts[0].conflict_type, WebDavConflictType::Otp);
    assert_eq!(conflicts[0].default_choice, WebDavConflictChoice::Remote);

    let no_conflict = build_webdav_conflicts(&local, &remote, Some(25));
    assert!(no_conflict.is_empty());
}

#[test]
fn merge_uses_user_conflict_selection_and_preserves_local_choice() {
    let local = WebDavSyncSnapshot {
        accounts: vec![otp_account("otp-1", "Local", "alice@example.com", 20)],
        ..WebDavSyncSnapshot::default()
    };
    let remote = WebDavSyncSnapshot {
        accounts: vec![otp_account("otp-1", "Remote", "alice@example.com", 30)],
        ..WebDavSyncSnapshot::default()
    };

    let result = merge_webdav_snapshots(
        &local,
        &remote,
        Some(10),
        &[WebDavConflictSelection {
            key: "OTP:otp-1".to_string(),
            choice: WebDavConflictChoice::Local,
        }],
    );

    assert_eq!(result.conflicts.len(), 1);
    assert_eq!(result.snapshot.accounts.len(), 1);
    assert_eq!(result.snapshot.accounts[0].issuer, "Local");
}

#[test]
fn merge_never_rolls_back_hotp_counter() {
    let local = WebDavSyncSnapshot {
        accounts: vec![hotp_account("otp-1", 42, 30)],
        ..WebDavSyncSnapshot::default()
    };
    let remote = WebDavSyncSnapshot {
        accounts: vec![hotp_account("otp-1", 10, 40)],
        ..WebDavSyncSnapshot::default()
    };

    let result = merge_webdav_snapshots(&local, &remote, Some(20), &[]);

    assert_eq!(result.snapshot.accounts.len(), 1);
    assert_eq!(result.snapshot.accounts[0].counter, 42);
    assert_eq!(result.snapshot.accounts[0].updated_at_epoch_seconds, 40);
}

#[test]
fn remote_tombstone_deletes_older_local_otp_by_secret_hash() {
    let account = otp_account("local-id", "Example", "alice@example.com", 20);
    let secret_hash = account.secret_hash_hex();
    let local = WebDavSyncSnapshot {
        accounts: vec![account],
        ..WebDavSyncSnapshot::default()
    };
    let remote = WebDavSyncSnapshot {
        deleted_otp_tombstones: vec![DeletedOtpTombstone {
            account_id: "remote-id".to_string(),
            secret_hash,
            deleted_at_epoch_seconds: 30,
        }],
        ..WebDavSyncSnapshot::default()
    };

    let result = merge_webdav_snapshots(&local, &remote, Some(10), &[]);

    assert!(result.snapshot.accounts.is_empty());
    assert_eq!(result.snapshot.deleted_otp_tombstones.len(), 1);
}

#[test]
fn local_group_selection_skips_remote_group_urls_and_logins() {
    let local = WebDavSyncSnapshot {
        vault: VaultSyncSnapshot {
            groups: vec![vault_group("group-1", "Local Group", 30)],
            logins: vec![vault_login("login-1", "group-1", "Local Login", 30)],
            ..VaultSyncSnapshot::default()
        },
        ..WebDavSyncSnapshot::default()
    };
    let remote = WebDavSyncSnapshot {
        vault: VaultSyncSnapshot {
            groups: vec![vault_group("group-1", "Remote Group", 40)],
            logins: vec![vault_login("login-2", "group-1", "Remote Login", 40)],
            ..VaultSyncSnapshot::default()
        },
        ..WebDavSyncSnapshot::default()
    };

    let result = merge_webdav_snapshots(
        &local,
        &remote,
        Some(20),
        &[WebDavConflictSelection {
            key: "VAULT_GROUP:group-1".to_string(),
            choice: WebDavConflictChoice::Local,
        }],
    );

    assert_eq!(result.snapshot.vault.groups.len(), 1);
    assert_eq!(result.snapshot.vault.groups[0].name, "Local Group");
    assert_eq!(result.snapshot.vault.logins.len(), 1);
    assert_eq!(result.snapshot.vault.logins[0].title, "Local Login");
}

#[test]
fn vault_tombstone_removes_group_and_group_children() {
    let local = WebDavSyncSnapshot {
        vault: VaultSyncSnapshot {
            groups: vec![vault_group("group-1", "Local Group", 20)],
            logins: vec![vault_login("login-1", "group-1", "Local Login", 20)],
            ..VaultSyncSnapshot::default()
        },
        ..WebDavSyncSnapshot::default()
    };
    let remote = WebDavSyncSnapshot {
        vault: VaultSyncSnapshot {
            deleted_tombstones: vec![DeletedVaultTombstone {
                entity_type: VaultTombstoneType::Group,
                entity_id: "group-1".to_string(),
                deleted_at_epoch_seconds: 30,
            }],
            ..VaultSyncSnapshot::default()
        },
        ..WebDavSyncSnapshot::default()
    };

    let result = merge_webdav_snapshots(&local, &remote, Some(10), &[]);

    assert!(result.snapshot.vault.groups.is_empty());
    assert!(result.snapshot.vault.logins.is_empty());
    assert_eq!(result.snapshot.vault.deleted_tombstones.len(), 1);
}

fn otp_account(id: &str, issuer: &str, account_name: &str, updated_at: u64) -> OtpAccount {
    OtpAccount::new_with_metadata(
        OtpAccountInput {
            issuer: issuer.to_string(),
            account_name: account_name.to_string(),
            secret: b"shared-secret".to_vec(),
            token_type: OtpType::Totp,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period_seconds: 30,
            counter: 0,
        },
        OtpAccountMetadata {
            id: id.to_string(),
            created_at_epoch_seconds: 1,
            updated_at_epoch_seconds: updated_at,
            ..OtpAccountMetadata::default()
        },
    )
    .unwrap()
}

fn hotp_account(id: &str, counter: u64, updated_at: u64) -> OtpAccount {
    OtpAccount::new_with_metadata(
        OtpAccountInput {
            issuer: "HOTP".to_string(),
            account_name: "counter@example.com".to_string(),
            secret: b"shared-secret".to_vec(),
            token_type: OtpType::Hotp,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period_seconds: 30,
            counter,
        },
        OtpAccountMetadata {
            id: id.to_string(),
            created_at_epoch_seconds: 1,
            updated_at_epoch_seconds: updated_at,
            ..OtpAccountMetadata::default()
        },
    )
    .unwrap()
}

fn vault_group(id: &str, name: &str, updated_at: u64) -> VaultGroup {
    VaultGroup {
        id: id.to_string(),
        name: name.to_string(),
        sort_index: 0,
        created_at_epoch_seconds: 1,
        updated_at_epoch_seconds: updated_at,
        deleted_at_epoch_seconds: None,
    }
}

fn vault_login(id: &str, group_id: &str, title: &str, updated_at: u64) -> VaultLogin {
    VaultLogin {
        id: id.to_string(),
        group_id: group_id.to_string(),
        title: title.to_string(),
        username: "alice".to_string(),
        password: "password".to_string(),
        notes: String::new(),
        sort_index: 0,
        created_at_epoch_seconds: 1,
        updated_at_epoch_seconds: updated_at,
        deleted_at_epoch_seconds: None,
        linked_otp_account_ids: Vec::new(),
    }
}
