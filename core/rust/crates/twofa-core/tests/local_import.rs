use serde_json::Value;
use twofa_core::twofa_merge_webdav_snapshot;

#[test]
fn local_backup_merge_vectors() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../../test-vectors/local-backup-merge-cases.json"
    ))
    .unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let result: Value = serde_json::from_str(&twofa_merge_webdav_snapshot(
            &case["local"].to_string(),
            &case["backup"].to_string(),
            &case["options"].to_string(),
        ))
        .unwrap();
        assert_eq!(result["ok"], case["valid"], "{}", case["name"]);
        if case["valid"] == false {
            continue;
        }
        let value = &result["value"];
        let keys: Vec<&Value> = value["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| &v["key"])
            .collect();
        assert_eq!(
            serde_json::to_value(keys).unwrap(),
            case["expected_conflicts"],
            "{}",
            case["name"]
        );
        for (kind, path) in [
            ("accounts", "/snapshot/accounts"),
            ("groups", "/snapshot/vault/groups"),
            ("urls", "/snapshot/vault/urls"),
            ("logins", "/snapshot/vault/logins"),
        ] {
            let ids: Vec<&Value> = value
                .pointer(path)
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|v| &v["id"])
                .collect();
            assert_eq!(
                serde_json::to_value(ids).unwrap(),
                case["expected_ids"][kind],
                "{} / {}",
                case["name"],
                kind
            );
        }
        assert_eq!(
            value["snapshot"]["deleted_otp_tombstones"],
            serde_json::json!([])
        );
        assert_eq!(
            value["snapshot"]["vault"]["deleted_vault_tombstones"],
            serde_json::json!([])
        );
        for (path, expected) in case["expected_values"].as_object().unwrap() {
            assert_eq!(
                value.pointer(path).unwrap(),
                expected,
                "{} / {}",
                case["name"],
                path
            );
        }
        let summaries = value["conflicts"].to_string();
        assert!(!summaries.contains("fixture-password"));
        assert!(!summaries.contains("JBSWY3DPEHPK3PXP"));
    }
}
