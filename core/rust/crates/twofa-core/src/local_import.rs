//! 本地完整备份只产生待写入的增量；绝不执行备份中的 tombstone。
use crate::error::{CoreError, CoreResult};
use crate::facade::snapshot_to_json;
use crate::model::{VaultTombstoneType, WebDavSyncSnapshot};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub(crate) fn plan(
    local: &WebDavSyncSnapshot,
    backup: &WebDavSyncSnapshot,
    options: &Value,
) -> CoreResult<Value> {
    let l = snapshot_to_json(local)?;
    let b = snapshot_to_json(backup)?;
    let choices: HashMap<&str, &str> = options["decisions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| Some((v["key"].as_str()?, v["choice"].as_str()?)))
        .collect();
    let mut conflicts = Vec::new();
    let mut incoming_secrets = HashSet::new();
    let mut incoming_links = HashSet::new();
    for account in &backup.accounts {
        if !incoming_secrets.insert(account.secret_hash_hex()) {
            return Err(CoreError::InvalidBackupPayload);
        }
        // id 与 secret 分别指向不同本地条目时不可猜测合并目标。
        if let Some(same_id) = local.accounts.iter().find(|a| a.id == account.id) {
            if local
                .accounts
                .iter()
                .any(|a| a.id != same_id.id && a.secret == account.secret)
            {
                return Err(CoreError::InvalidBackupPayload);
            }
        }
    }
    for login in &backup.vault.logins {
        for id in &login.linked_otp_account_ids {
            if !incoming_links.insert(id) {
                return Err(CoreError::InvalidBackupPayload);
            }
        }
    }
    let mut changes = json!({"schema_version":1,"accounts":[],"deleted_otp_tombstones":[],
        "vault":{"groups":[],"urls":[],"logins":[],"deleted_vault_tombstones":[]}});
    let mut otp_ids = HashMap::new();
    let mut available_otps: HashSet<String> = local
        .accounts
        .iter()
        .filter(|a| {
            !local
                .deleted_otp_tombstones
                .iter()
                .any(|t| t.account_id == a.id || t.secret_hash == a.secret_hash_hex())
        })
        .map(|a| a.id.clone())
        .collect();
    let mut available_groups: HashSet<String> = local
        .vault
        .groups
        .iter()
        .filter(|g| {
            g.deleted_at_epoch_seconds.is_none()
                && !local
                    .vault
                    .deleted_tombstones
                    .iter()
                    .any(|t| t.entity_type == VaultTombstoneType::Group && t.entity_id == g.id)
        })
        .map(|g| g.id.clone())
        .collect();
    // 先规划父对象，再决定子对象能否导入；保留本地删除状态时不导入孤立子对象。
    for (kind, path) in [
        ("OTP", "/accounts"),
        ("GROUP", "/vault/groups"),
        ("URL", "/vault/urls"),
        ("LOGIN", "/vault/logins"),
    ] {
        let incoming = b
            .pointer(path)
            .and_then(Value::as_array)
            .ok_or(CoreError::InvalidBackupPayload)?;
        let existing = l
            .pointer(path)
            .and_then(Value::as_array)
            .ok_or(CoreError::InvalidBackupPayload)?;
        let mut seen = HashSet::new();
        for source in incoming {
            if !source["deleted_at"].is_null() {
                continue;
            }
            let source_id = source["id"]
                .as_str()
                .ok_or(CoreError::InvalidBackupPayload)?;
            if (kind == "GROUP"
                && backup
                    .vault
                    .groups
                    .iter()
                    .any(|g| g.id == source_id && g.deleted_at_epoch_seconds.is_some()))
                || (kind == "LOGIN"
                    && backup
                        .vault
                        .logins
                        .iter()
                        .any(|g| g.id == source_id && g.deleted_at_epoch_seconds.is_some()))
            {
                continue;
            }
            let old = existing
                .iter()
                .find(|v| v["id"] == source["id"])
                .or_else(|| {
                    if kind == "OTP" {
                        existing
                            .iter()
                            .find(|v| v["secret_base32"] == source["secret_base32"])
                    } else {
                        None
                    }
                });
            let tombstone_id = if kind == "OTP" {
                backup
                    .accounts
                    .iter()
                    .find(|a| a.id == source_id)
                    .and_then(|a| {
                        local.deleted_otp_tombstones.iter().find(|t| {
                            t.account_id == source_id || t.secret_hash == a.secret_hash_hex()
                        })
                    })
                    .map(|t| t.account_id.as_str())
            } else {
                None
            };
            let target_id = old
                .and_then(|v| v["id"].as_str())
                .or(tombstone_id)
                .unwrap_or(source_id);
            // 同一备份内重复身份拒绝整体导入，避免顺序决定覆盖结果。
            if !seen.insert(target_id.to_string()) {
                return Err(CoreError::InvalidBackupPayload);
            }
            if kind == "OTP" {
                otp_ids.insert(source_id.to_string(), target_id.to_string());
            }
            let deleted = if kind == "OTP" {
                let account = backup
                    .accounts
                    .iter()
                    .find(|a| a.id == source_id)
                    .ok_or(CoreError::InvalidBackupPayload)?;
                local.deleted_otp_tombstones.iter().any(|t| {
                    t.account_id == target_id || t.secret_hash == account.secret_hash_hex()
                })
            } else {
                (kind == "GROUP"
                    && local
                        .vault
                        .groups
                        .iter()
                        .any(|g| g.id == target_id && g.deleted_at_epoch_seconds.is_some()))
                    || (kind == "LOGIN"
                        && local
                            .vault
                            .logins
                            .iter()
                            .any(|g| g.id == target_id && g.deleted_at_epoch_seconds.is_some()))
                    || local.vault.deleted_tombstones.iter().any(|t| {
                        format!("{:?}", t.entity_type).to_uppercase() == kind
                            && t.entity_id == target_id
                    })
            };
            let mut value = source.clone();
            value["id"] = json!(target_id);
            if (kind == "URL" || kind == "LOGIN")
                && !available_groups.contains(value["group_id"].as_str().unwrap_or(""))
            {
                continue;
            }
            if kind == "LOGIN" {
                let links: Vec<Value> = source["linked_otp_account_ids"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|id| id.as_str())
                    .map(|id| otp_ids.get(id).map(String::as_str).unwrap_or(id))
                    .filter(|id| available_otps.contains(*id))
                    .take(1)
                    .map(|id| json!(id))
                    .collect();
                value["linked_otp_account_ids"] = json!(links);
            }
            let differs = old.is_some_and(|v| content(v) != content(&value));
            let key = format!("{kind}:{source_id}");
            if deleted || differs {
                let title = match kind {
                    "OTP" => format!(
                        "2FA：{} / {}",
                        source["issuer"].as_str().unwrap_or(""),
                        source["account_name"].as_str().unwrap_or("")
                    ),
                    "GROUP" => format!("分组：{}", source["name"].as_str().unwrap_or("")),
                    "URL" => format!("网站：{}", source["url"].as_str().unwrap_or("")),
                    _ => format!("账号：{}", source["title"].as_str().unwrap_or("")),
                };
                conflicts.push(json!({"key":key,"title":title,
                    "local_summary":if deleted { "本机已删除；保留本地则不恢复".to_string() } else { summary(old.unwrap(), &value, kind) },
                    "remote_summary":if deleted { "从备份恢复此条目".to_string() } else { summary(&value, old.unwrap(), kind) }}));
                if choices.get(key.as_str()) != Some(&"REMOTE") {
                    continue;
                }
            } else if old.is_some() {
                continue;
            }
            if kind == "OTP" {
                available_otps.insert(target_id.to_string());
            }
            if kind == "GROUP" {
                available_groups.insert(target_id.to_string());
            }
            if kind == "LOGIN" {
                // 接管已被其他账号使用的 OTP 需要独立确认，不能静默解除原关联。
                let link = value["linked_otp_account_ids"][0]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                let owner = local
                    .vault
                    .logins
                    .iter()
                    .find(|v| v.id != target_id && v.linked_otp_account_ids.contains(&link));
                if let Some(owner) = owner {
                    let link_key = format!("LINK:{source_id}");
                    conflicts.push(json!({"key":link_key,"title":"2FA 关联已被占用",
                        "local_summary":format!("保留账号 {} 的关联；导入条目不关联此 2FA", owner.title),
                        "remote_summary":"将此 2FA 关联转移给备份中的账号"}));
                    if choices.get(link_key.as_str()) != Some(&"REMOTE") {
                        value["linked_otp_account_ids"] = json!([]);
                    }
                }
            }
            if kind != "URL" {
                value["updated_at"] = options["imported_at"].clone();
                if let Some(old) = old {
                    value["created_at"] = old["created_at"].clone();
                }
            }
            changes
                .pointer_mut(path)
                .and_then(Value::as_array_mut)
                .unwrap()
                .push(value);
        }
    }
    Ok(json!({"snapshot":changes,"conflicts":conflicts}))
}

fn content(value: &Value) -> Value {
    let mut value = value.clone();
    if let Some(object) = value.as_object_mut() {
        for key in ["id", "created_at", "updated_at"] {
            object.remove(key);
        }
    }
    value
}

fn summary(value: &Value, other: &Value, kind: &str) -> String {
    match kind {
        "OTP" => format!(
            "{} / {} · {} · {} 位 · 计数器 {} · 密钥{}",
            value["issuer"],
            value["account_name"],
            value["token_type"],
            value["digits"],
            value["counter"],
            if value["secret_base32"] == other["secret_base32"] {
                "相同"
            } else {
                "不同"
            }
        ),
        "GROUP" => format!("名称：{} · 排序：{}", value["name"], value["sort_index"]),
        "URL" => format!("{} · {}", value["label"], value["url"]),
        _ => format!(
            "标题：{} · 用户名：{} · 备注：{} · 密码{} · 2FA：{}",
            value["title"],
            value["username"],
            value["notes"],
            if value["password"] == other["password"] {
                "相同"
            } else {
                "不同"
            },
            value["linked_otp_account_ids"]
        ),
    }
}
