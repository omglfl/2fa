use crate::model::{
    DeletedOtpTombstone, DeletedVaultTombstone, OtpAccount, OtpType, VaultGroup, VaultGroupUrl,
    VaultLogin, VaultSyncSnapshot, VaultTombstoneType, WebDavSyncSnapshot,
};
use std::collections::{HashMap, HashSet};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebDavConflictType {
    Otp,
    VaultGroup,
    VaultLogin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebDavConflictChoice {
    Local,
    Remote,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDavConflictItem {
    pub key: String,
    pub conflict_type: WebDavConflictType,
    pub local_id: String,
    pub remote_id: String,
    pub title: String,
    pub local_summary: String,
    pub remote_summary: String,
    pub local_updated_at_epoch_seconds: Option<u64>,
    pub remote_updated_at_epoch_seconds: Option<u64>,
    pub default_choice: WebDavConflictChoice,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDavConflictSelection {
    pub key: String,
    pub choice: WebDavConflictChoice,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDavMergeResult {
    pub snapshot: WebDavSyncSnapshot,
    pub conflicts: Vec<WebDavConflictItem>,
}

pub fn build_webdav_conflicts(
    local_snapshot: &WebDavSyncSnapshot,
    remote_snapshot: &WebDavSyncSnapshot,
    last_synced_at_epoch_seconds: Option<u64>,
) -> Vec<WebDavConflictItem> {
    let mut conflicts = Vec::new();

    for remote_account in &remote_snapshot.accounts {
        let local_account = find_local_account(local_snapshot, remote_account);
        if let Some(local_account) = local_account {
            if !otp_content_equals(local_account, remote_account)
                && is_update_conflict(
                    local_account.updated_at_epoch_seconds,
                    remote_account.updated_at_epoch_seconds,
                    last_synced_at_epoch_seconds,
                )
            {
                conflicts.push(WebDavConflictItem {
                    key: conflict_key(WebDavConflictType::Otp, &remote_account.id),
                    conflict_type: WebDavConflictType::Otp,
                    local_id: local_account.id.clone(),
                    remote_id: remote_account.id.clone(),
                    title: format!(
                        "2FA：{} / {}",
                        remote_account.issuer, remote_account.account_name
                    ),
                    local_summary: otp_conflict_summary(local_account),
                    remote_summary: otp_conflict_summary(remote_account),
                    local_updated_at_epoch_seconds: Some(local_account.updated_at_epoch_seconds),
                    remote_updated_at_epoch_seconds: Some(remote_account.updated_at_epoch_seconds),
                    default_choice: default_conflict_choice(
                        local_account.updated_at_epoch_seconds,
                        remote_account.updated_at_epoch_seconds,
                    ),
                });
            }
        }
    }

    let local_groups_by_id = local_snapshot
        .vault
        .groups
        .iter()
        .map(|group| (group.id.as_str(), group))
        .collect::<HashMap<_, _>>();
    for remote_group in &remote_snapshot.vault.groups {
        if let Some(local_group) = local_groups_by_id.get(remote_group.id.as_str()) {
            if !vault_group_content_equals(local_group, remote_group)
                && is_update_conflict(
                    local_group.updated_at_epoch_seconds,
                    remote_group.updated_at_epoch_seconds,
                    last_synced_at_epoch_seconds,
                )
            {
                conflicts.push(WebDavConflictItem {
                    key: conflict_key(WebDavConflictType::VaultGroup, &remote_group.id),
                    conflict_type: WebDavConflictType::VaultGroup,
                    local_id: local_group.id.clone(),
                    remote_id: remote_group.id.clone(),
                    title: format!("密码库分组：{}", remote_group.name),
                    local_summary: vault_group_conflict_summary(local_group),
                    remote_summary: vault_group_conflict_summary(remote_group),
                    local_updated_at_epoch_seconds: Some(local_group.updated_at_epoch_seconds),
                    remote_updated_at_epoch_seconds: Some(remote_group.updated_at_epoch_seconds),
                    default_choice: default_conflict_choice(
                        local_group.updated_at_epoch_seconds,
                        remote_group.updated_at_epoch_seconds,
                    ),
                });
            }
        }
    }

    let local_logins_by_id = local_snapshot
        .vault
        .logins
        .iter()
        .map(|login| (login.id.as_str(), login))
        .collect::<HashMap<_, _>>();
    for remote_login in &remote_snapshot.vault.logins {
        if let Some(local_login) = local_logins_by_id.get(remote_login.id.as_str()) {
            if !vault_login_content_equals(local_login, remote_login)
                && is_update_conflict(
                    local_login.updated_at_epoch_seconds,
                    remote_login.updated_at_epoch_seconds,
                    last_synced_at_epoch_seconds,
                )
            {
                conflicts.push(WebDavConflictItem {
                    key: conflict_key(WebDavConflictType::VaultLogin, &remote_login.id),
                    conflict_type: WebDavConflictType::VaultLogin,
                    local_id: local_login.id.clone(),
                    remote_id: remote_login.id.clone(),
                    title: format!("账号密码：{}", remote_login.title),
                    local_summary: vault_login_conflict_summary(local_login, remote_login),
                    remote_summary: vault_login_conflict_summary(remote_login, local_login),
                    local_updated_at_epoch_seconds: Some(local_login.updated_at_epoch_seconds),
                    remote_updated_at_epoch_seconds: Some(remote_login.updated_at_epoch_seconds),
                    default_choice: default_conflict_choice(
                        local_login.updated_at_epoch_seconds,
                        remote_login.updated_at_epoch_seconds,
                    ),
                });
            }
        }
    }

    conflicts
}

pub fn merge_webdav_snapshots(
    local_snapshot: &WebDavSyncSnapshot,
    remote_snapshot: &WebDavSyncSnapshot,
    last_synced_at_epoch_seconds: Option<u64>,
    selections: &[WebDavConflictSelection],
) -> WebDavMergeResult {
    let conflicts = build_webdav_conflicts(
        local_snapshot,
        remote_snapshot,
        last_synced_at_epoch_seconds,
    );
    let choices = effective_choices(&conflicts, selections);
    let skipped_remote_group_ids = skipped_remote_group_ids(&conflicts, &choices);

    WebDavMergeResult {
        snapshot: WebDavSyncSnapshot {
            accounts: merge_otp_accounts(local_snapshot, remote_snapshot, &conflicts, &choices),
            deleted_otp_tombstones: merge_otp_tombstones(
                &local_snapshot.deleted_otp_tombstones,
                &remote_snapshot.deleted_otp_tombstones,
            ),
            vault: VaultSyncSnapshot {
                groups: merge_vault_groups(local_snapshot, remote_snapshot, &conflicts, &choices),
                urls: merge_vault_urls(local_snapshot, remote_snapshot, &skipped_remote_group_ids),
                logins: merge_vault_logins(
                    local_snapshot,
                    remote_snapshot,
                    &conflicts,
                    &choices,
                    &skipped_remote_group_ids,
                ),
                deleted_tombstones: merge_vault_tombstones(
                    &local_snapshot.vault.deleted_tombstones,
                    &remote_snapshot.vault.deleted_tombstones,
                ),
            },
        },
        conflicts,
    }
}

fn merge_otp_accounts(
    local_snapshot: &WebDavSyncSnapshot,
    remote_snapshot: &WebDavSyncSnapshot,
    conflicts: &[WebDavConflictItem],
    choices: &HashMap<String, WebDavConflictChoice>,
) -> Vec<OtpAccount> {
    let tombstones = merge_otp_tombstones(
        &local_snapshot.deleted_otp_tombstones,
        &remote_snapshot.deleted_otp_tombstones,
    );
    let tombstone_by_id = latest_otp_tombstone_by_id(&tombstones);
    let tombstone_by_secret = latest_otp_tombstone_by_secret(&tombstones);
    let conflict_by_remote_id = conflict_by_remote_id(conflicts, WebDavConflictType::Otp);
    let conflict_by_local_id = conflict_by_local_id(conflicts, WebDavConflictType::Otp);

    let mut merged = Vec::new();
    let mut processed_local_ids = HashSet::new();
    let mut processed_remote_ids = HashSet::new();

    for remote in &remote_snapshot.accounts {
        if is_account_deleted(remote, &tombstone_by_id, &tombstone_by_secret) {
            processed_remote_ids.insert(remote.id.clone());
            continue;
        }
        if let Some(local) = find_local_account(local_snapshot, remote) {
            processed_local_ids.insert(local.id.clone());
            processed_remote_ids.insert(remote.id.clone());
            if is_account_deleted(local, &tombstone_by_id, &tombstone_by_secret) {
                continue;
            }
            let key = conflict_by_remote_id
                .get(remote.id.as_str())
                .map(|conflict| conflict.key.as_str());
            let selected = key
                .and_then(|key| choices.get(key))
                .copied()
                .unwrap_or_else(|| {
                    default_conflict_choice(
                        local.updated_at_epoch_seconds,
                        remote.updated_at_epoch_seconds,
                    )
                });
            let mut account = match selected {
                WebDavConflictChoice::Local => local.clone(),
                WebDavConflictChoice::Remote => account_with_stable_local_id(local, remote),
            };
            account = advance_hotp_counter(account, local, remote);
            push_unique_account(&mut merged, account);
        } else {
            processed_remote_ids.insert(remote.id.clone());
            push_unique_account(&mut merged, remote.clone());
        }
    }

    for local in &local_snapshot.accounts {
        if processed_local_ids.contains(&local.id) || processed_remote_ids.contains(&local.id) {
            continue;
        }
        if conflict_by_local_id.contains_key(local.id.as_str())
            || is_account_deleted(local, &tombstone_by_id, &tombstone_by_secret)
        {
            continue;
        }
        push_unique_account(&mut merged, local.clone());
    }

    merged.sort_by_key(|account| account.sort_index);
    merged
}

fn merge_vault_groups(
    local_snapshot: &WebDavSyncSnapshot,
    remote_snapshot: &WebDavSyncSnapshot,
    conflicts: &[WebDavConflictItem],
    choices: &HashMap<String, WebDavConflictChoice>,
) -> Vec<VaultGroup> {
    let tombstones = merge_vault_tombstones(
        &local_snapshot.vault.deleted_tombstones,
        &remote_snapshot.vault.deleted_tombstones,
    );
    let deleted_group_ids = deleted_vault_ids(&tombstones, VaultTombstoneType::Group);
    let remote_by_id = remote_snapshot
        .vault
        .groups
        .iter()
        .map(|group| (group.id.as_str(), group))
        .collect::<HashMap<_, _>>();
    let conflict_by_remote_id = conflict_by_remote_id(conflicts, WebDavConflictType::VaultGroup);
    let mut merged = Vec::new();
    let mut processed = HashSet::new();

    for local in &local_snapshot.vault.groups {
        if deleted_group_ids.contains(&local.id) {
            continue;
        }
        if let Some(remote) = remote_by_id.get(local.id.as_str()) {
            processed.insert(local.id.clone());
            if deleted_group_ids.contains(&remote.id) {
                continue;
            }
            let key = conflict_by_remote_id
                .get(remote.id.as_str())
                .map(|conflict| conflict.key.as_str());
            let selected = key
                .and_then(|key| choices.get(key))
                .copied()
                .unwrap_or_else(|| {
                    default_conflict_choice(
                        local.updated_at_epoch_seconds,
                        remote.updated_at_epoch_seconds,
                    )
                });
            merged.push(match selected {
                WebDavConflictChoice::Local => local.clone(),
                WebDavConflictChoice::Remote => (*remote).clone(),
            });
        } else {
            merged.push(local.clone());
        }
    }

    for remote in &remote_snapshot.vault.groups {
        if processed.contains(&remote.id) || deleted_group_ids.contains(&remote.id) {
            continue;
        }
        merged.push(remote.clone());
    }

    merged.sort_by_key(|group| group.sort_index);
    merged
}

fn merge_vault_urls(
    local_snapshot: &WebDavSyncSnapshot,
    remote_snapshot: &WebDavSyncSnapshot,
    skipped_remote_group_ids: &HashSet<String>,
) -> Vec<VaultGroupUrl> {
    let tombstones = merge_vault_tombstones(
        &local_snapshot.vault.deleted_tombstones,
        &remote_snapshot.vault.deleted_tombstones,
    );
    let deleted_group_ids = deleted_vault_ids(&tombstones, VaultTombstoneType::Group);
    let deleted_url_ids = deleted_vault_ids(&tombstones, VaultTombstoneType::Url);
    let mut merged_by_id = HashMap::<String, VaultGroupUrl>::new();

    for local in &local_snapshot.vault.urls {
        if !deleted_url_ids.contains(&local.id) && !deleted_group_ids.contains(&local.group_id) {
            merged_by_id.insert(local.id.clone(), local.clone());
        }
    }
    for remote in &remote_snapshot.vault.urls {
        if deleted_url_ids.contains(&remote.id)
            || deleted_group_ids.contains(&remote.group_id)
            || skipped_remote_group_ids.contains(&remote.group_id)
        {
            continue;
        }
        merged_by_id.insert(remote.id.clone(), remote.clone());
    }

    let mut merged = merged_by_id.into_values().collect::<Vec<_>>();
    merged.sort_by_key(|url| url.sort_index);
    merged
}

fn merge_vault_logins(
    local_snapshot: &WebDavSyncSnapshot,
    remote_snapshot: &WebDavSyncSnapshot,
    conflicts: &[WebDavConflictItem],
    choices: &HashMap<String, WebDavConflictChoice>,
    skipped_remote_group_ids: &HashSet<String>,
) -> Vec<VaultLogin> {
    let tombstones = merge_vault_tombstones(
        &local_snapshot.vault.deleted_tombstones,
        &remote_snapshot.vault.deleted_tombstones,
    );
    let deleted_group_ids = deleted_vault_ids(&tombstones, VaultTombstoneType::Group);
    let deleted_login_ids = deleted_vault_ids(&tombstones, VaultTombstoneType::Login);
    let remote_by_id = remote_snapshot
        .vault
        .logins
        .iter()
        .map(|login| (login.id.as_str(), login))
        .collect::<HashMap<_, _>>();
    let conflict_by_remote_id = conflict_by_remote_id(conflicts, WebDavConflictType::VaultLogin);
    let mut merged = Vec::new();
    let mut processed = HashSet::new();

    for local in &local_snapshot.vault.logins {
        if deleted_login_ids.contains(&local.id) || deleted_group_ids.contains(&local.group_id) {
            continue;
        }
        if let Some(remote) = remote_by_id.get(local.id.as_str()) {
            processed.insert(local.id.clone());
            if deleted_login_ids.contains(&remote.id)
                || deleted_group_ids.contains(&remote.group_id)
                || skipped_remote_group_ids.contains(&remote.group_id)
            {
                merged.push(local.clone());
                continue;
            }
            let key = conflict_by_remote_id
                .get(remote.id.as_str())
                .map(|conflict| conflict.key.as_str());
            let selected = key
                .and_then(|key| choices.get(key))
                .copied()
                .unwrap_or_else(|| {
                    default_conflict_choice(
                        local.updated_at_epoch_seconds,
                        remote.updated_at_epoch_seconds,
                    )
                });
            merged.push(match selected {
                WebDavConflictChoice::Local => local.clone(),
                WebDavConflictChoice::Remote => (*remote).clone(),
            });
        } else {
            merged.push(local.clone());
        }
    }

    for remote in &remote_snapshot.vault.logins {
        if processed.contains(&remote.id)
            || deleted_login_ids.contains(&remote.id)
            || deleted_group_ids.contains(&remote.group_id)
            || skipped_remote_group_ids.contains(&remote.group_id)
        {
            continue;
        }
        merged.push(remote.clone());
    }

    merged.sort_by_key(|login| login.sort_index);
    merged
}

fn merge_otp_tombstones(
    local: &[DeletedOtpTombstone],
    remote: &[DeletedOtpTombstone],
) -> Vec<DeletedOtpTombstone> {
    let mut by_id = HashMap::<String, DeletedOtpTombstone>::new();
    for tombstone in local.iter().chain(remote) {
        by_id
            .entry(tombstone.account_id.clone())
            .and_modify(|existing| {
                if tombstone.deleted_at_epoch_seconds > existing.deleted_at_epoch_seconds {
                    *existing = tombstone.clone();
                }
            })
            .or_insert_with(|| tombstone.clone());
    }
    by_id.into_values().collect()
}

fn merge_vault_tombstones(
    local: &[DeletedVaultTombstone],
    remote: &[DeletedVaultTombstone],
) -> Vec<DeletedVaultTombstone> {
    let mut by_key = HashMap::<(VaultTombstoneType, String), DeletedVaultTombstone>::new();
    for tombstone in local.iter().chain(remote) {
        let key = (tombstone.entity_type, tombstone.entity_id.clone());
        by_key
            .entry(key)
            .and_modify(|existing| {
                if tombstone.deleted_at_epoch_seconds > existing.deleted_at_epoch_seconds {
                    *existing = tombstone.clone();
                }
            })
            .or_insert_with(|| tombstone.clone());
    }
    by_key.into_values().collect()
}

fn find_local_account<'a>(
    local_snapshot: &'a WebDavSyncSnapshot,
    remote_account: &OtpAccount,
) -> Option<&'a OtpAccount> {
    local_snapshot
        .accounts
        .iter()
        .find(|account| account.id == remote_account.id)
        .or_else(|| {
            local_snapshot
                .accounts
                .iter()
                .find(|account| account.secret == remote_account.secret)
        })
}

fn account_with_stable_local_id(local: &OtpAccount, remote: &OtpAccount) -> OtpAccount {
    if local.id == remote.id {
        remote.clone()
    } else {
        OtpAccount {
            id: local.id.clone(),
            ..remote.clone()
        }
    }
}

fn advance_hotp_counter(
    mut selected: OtpAccount,
    local: &OtpAccount,
    remote: &OtpAccount,
) -> OtpAccount {
    if local.token_type == OtpType::Hotp && remote.token_type == OtpType::Hotp {
        selected.counter = selected.counter.max(local.counter).max(remote.counter);
    }
    selected
}

fn push_unique_account(accounts: &mut Vec<OtpAccount>, account: OtpAccount) {
    if accounts
        .iter()
        .any(|existing| existing.id == account.id || existing.secret == account.secret)
    {
        return;
    }
    accounts.push(account);
}

fn is_account_deleted(
    account: &OtpAccount,
    tombstone_by_id: &HashMap<String, DeletedOtpTombstone>,
    tombstone_by_secret: &HashMap<String, DeletedOtpTombstone>,
) -> bool {
    let tombstone = tombstone_by_id
        .get(&account.id)
        .or_else(|| tombstone_by_secret.get(&account.secret_hash_hex()));
    tombstone
        .map(|tombstone| tombstone.deleted_at_epoch_seconds >= account.updated_at_epoch_seconds)
        .unwrap_or(false)
}

fn latest_otp_tombstone_by_id(
    tombstones: &[DeletedOtpTombstone],
) -> HashMap<String, DeletedOtpTombstone> {
    let mut by_id = HashMap::<String, DeletedOtpTombstone>::new();
    for tombstone in tombstones {
        by_id
            .entry(tombstone.account_id.clone())
            .and_modify(|existing| {
                if tombstone.deleted_at_epoch_seconds > existing.deleted_at_epoch_seconds {
                    *existing = tombstone.clone();
                }
            })
            .or_insert_with(|| tombstone.clone());
    }
    by_id
}

fn latest_otp_tombstone_by_secret(
    tombstones: &[DeletedOtpTombstone],
) -> HashMap<String, DeletedOtpTombstone> {
    let mut by_secret = HashMap::<String, DeletedOtpTombstone>::new();
    for tombstone in tombstones {
        by_secret
            .entry(tombstone.secret_hash.clone())
            .and_modify(|existing| {
                if tombstone.deleted_at_epoch_seconds > existing.deleted_at_epoch_seconds {
                    *existing = tombstone.clone();
                }
            })
            .or_insert_with(|| tombstone.clone());
    }
    by_secret
}

fn deleted_vault_ids(
    tombstones: &[DeletedVaultTombstone],
    tombstone_type: VaultTombstoneType,
) -> HashSet<String> {
    tombstones
        .iter()
        .filter(|tombstone| tombstone.entity_type == tombstone_type)
        .map(|tombstone| tombstone.entity_id.clone())
        .collect()
}

fn effective_choices(
    conflicts: &[WebDavConflictItem],
    selections: &[WebDavConflictSelection],
) -> HashMap<String, WebDavConflictChoice> {
    let selection_by_key = selections
        .iter()
        .map(|selection| (selection.key.as_str(), selection.choice))
        .collect::<HashMap<_, _>>();
    conflicts
        .iter()
        .map(|conflict| {
            (
                conflict.key.clone(),
                selection_by_key
                    .get(conflict.key.as_str())
                    .copied()
                    .unwrap_or(conflict.default_choice),
            )
        })
        .collect()
}

fn skipped_remote_group_ids(
    conflicts: &[WebDavConflictItem],
    choices: &HashMap<String, WebDavConflictChoice>,
) -> HashSet<String> {
    conflicts
        .iter()
        .filter(|conflict| conflict.conflict_type == WebDavConflictType::VaultGroup)
        .filter(|conflict| choices.get(&conflict.key) == Some(&WebDavConflictChoice::Local))
        .map(|conflict| conflict.remote_id.clone())
        .collect()
}

fn conflict_by_remote_id(
    conflicts: &[WebDavConflictItem],
    conflict_type: WebDavConflictType,
) -> HashMap<&str, &WebDavConflictItem> {
    conflicts
        .iter()
        .filter(|conflict| conflict.conflict_type == conflict_type)
        .map(|conflict| (conflict.remote_id.as_str(), conflict))
        .collect()
}

fn conflict_by_local_id(
    conflicts: &[WebDavConflictItem],
    conflict_type: WebDavConflictType,
) -> HashMap<&str, &WebDavConflictItem> {
    conflicts
        .iter()
        .filter(|conflict| conflict.conflict_type == conflict_type)
        .map(|conflict| (conflict.local_id.as_str(), conflict))
        .collect()
}

fn conflict_key(conflict_type: WebDavConflictType, id: &str) -> String {
    let prefix = match conflict_type {
        WebDavConflictType::Otp => "OTP",
        WebDavConflictType::VaultGroup => "VAULT_GROUP",
        WebDavConflictType::VaultLogin => "VAULT_LOGIN",
    };
    format!("{prefix}:{id}")
}

fn is_update_conflict(local_updated: u64, remote_updated: u64, last_synced: Option<u64>) -> bool {
    last_synced
        .map(|last_synced| local_updated > last_synced && remote_updated > last_synced)
        .unwrap_or(true)
}

fn default_conflict_choice(local_updated: u64, remote_updated: u64) -> WebDavConflictChoice {
    if remote_updated >= local_updated {
        WebDavConflictChoice::Remote
    } else {
        WebDavConflictChoice::Local
    }
}

fn otp_content_equals(local: &OtpAccount, remote: &OtpAccount) -> bool {
    local.issuer == remote.issuer
        && local.account_name == remote.account_name
        && local.secret == remote.secret
        && local.token_type == remote.token_type
        && local.algorithm == remote.algorithm
        && local.digits == remote.digits
        && local.period_seconds == remote.period_seconds
        && local.counter == remote.counter
        && local.favorite == remote.favorite
        && local.sort_index == remote.sort_index
}

fn vault_group_content_equals(local: &VaultGroup, remote: &VaultGroup) -> bool {
    local.name == remote.name && local.sort_index == remote.sort_index
}

fn vault_login_content_equals(local: &VaultLogin, remote: &VaultLogin) -> bool {
    local.group_id == remote.group_id
        && local.title == remote.title
        && local.username == remote.username
        && local.password == remote.password
        && local.notes == remote.notes
        && local.sort_index == remote.sort_index
        && local.deleted_at_epoch_seconds == remote.deleted_at_epoch_seconds
        && local.linked_otp_account_ids == remote.linked_otp_account_ids
}

fn otp_conflict_summary(account: &OtpAccount) -> String {
    let time_line = if account.token_type == OtpType::Hotp {
        format!("计数器：{}", account.counter)
    } else {
        format!("周期：{}s", account.period_seconds)
    };
    format!(
        "名称：{}\n账号：{}\n类型：{}\n算法/位数：{} / {}\n{}\n更新时间：{}",
        account.issuer,
        account.account_name,
        token_type_name(account.token_type),
        algorithm_name(account.algorithm),
        account.digits,
        time_line,
        format_epoch_seconds(account.updated_at_epoch_seconds),
    )
}

fn vault_group_conflict_summary(group: &VaultGroup) -> String {
    format!(
        "名称：{}\n排序：{}\n更新时间：{}",
        group.name,
        group.sort_index,
        format_epoch_seconds(group.updated_at_epoch_seconds),
    )
}

fn vault_login_conflict_summary(login: &VaultLogin, compare_to: &VaultLogin) -> String {
    let linked_otp = if login.linked_otp_account_ids.is_empty() {
        "无".to_string()
    } else {
        login.linked_otp_account_ids.join(", ")
    };
    format!(
        "标题：{}\n用户名：{}\n密码：{}\n备注：{}\n关联 2FA：{}\n更新时间：{}",
        login.title,
        login.username,
        if login.password == compare_to.password {
            "相同"
        } else {
            "不同"
        },
        if login.notes.is_empty() {
            "无"
        } else {
            &login.notes
        },
        linked_otp,
        format_epoch_seconds(login.updated_at_epoch_seconds),
    )
}

fn format_epoch_seconds(epoch_seconds: u64) -> String {
    match OffsetDateTime::from_unix_timestamp(epoch_seconds as i64) {
        Ok(time) => time
            .format(&Rfc3339)
            .unwrap_or_else(|_| epoch_seconds.to_string()),
        Err(_) => epoch_seconds.to_string(),
    }
}

fn token_type_name(value: OtpType) -> &'static str {
    match value {
        OtpType::Totp => "TOTP",
        OtpType::Hotp => "HOTP",
        OtpType::Steam => "STEAM",
    }
}

fn algorithm_name(value: crate::model::OtpAlgorithm) -> &'static str {
    match value {
        crate::model::OtpAlgorithm::Sha1 => "SHA1",
        crate::model::OtpAlgorithm::Sha256 => "SHA256",
        crate::model::OtpAlgorithm::Sha512 => "SHA512",
    }
}
