# 数据模型规范

## 目标

定义平台无关的 OTP 账号和加密备份业务模型。

各平台数据库 schema 可以不同；本文件定义字段语义，不定义具体表结构。

## OTP 账号

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | string | 是 | App 生成的稳定 UUID。 |
| `issuer` | string | 是 | 服务或提供方名称。 |
| `account_name` | string | 是 | 面向用户展示的账号标识。 |
| `secret` | bytes | 是 | Base32 解码后的原始 secret，不能明文持久化。 |
| `token_type` | enum | 是 | `TOTP`、`HOTP` 或 `STEAM`。 |
| `algorithm` | enum | 是 | `SHA1`、`SHA256` 或 `SHA512`。 |
| `digits` | integer | 是 | TOTP/HOTP 通常为 `6`，允许 `6`、`7`、`8`；Steam 固定为 `5`。 |
| `period_seconds` | integer | 是 | TOTP/Steam 周期秒数；HOTP 可保留默认值。 |
| `counter` | integer | 是 | HOTP 计数器；TOTP/Steam 必须为 `0`。 |
| `color` | string | 否 | 可选 UI 颜色 token。 |
| `favorite` | boolean | 是 | 默认 `false`。 |
| `sort_index` | integer | 是 | 用户定义的稳定排序。 |
| `created_at` | timestamp | 是 | UTC 时间戳。 |
| `updated_at` | timestamp | 是 | UTC 时间戳。 |

## 默认值

- `token_type`: `TOTP`
- `algorithm`: `SHA1`
- `digits`: `6`
- `period_seconds`: `30`
- `counter`: `0`
- `favorite`: `false`

## 校验规则

- `issuer` 去除首尾空白后不能为空。
- `account_name` 去除首尾空白后不能为空。
- `secret` 必须能按 Base32 解码，且不能包含非法字符。
- `token_type` 只能是 `TOTP`、`HOTP` 或 `STEAM`。
- TOTP/HOTP 的 `digits` 应在 `6` 到 `8` 之间；Steam 的 `digits` 必须是 `5`。
- `period_seconds` 应不小于 `10`。
- `counter` 应为非负整数。

## 平台映射

各平台可以用不同方式保存加密后的 secret：

- Android：Room 保存元数据，Android Keystore 保护加密密钥。
- Apple 平台：SQLite 或 SwiftData 保存元数据，Keychain/CryptoKit 保护 secret。
- Windows：SQLite 保存元数据，DPAPI 或 Credential Locker 保护 secret。
- HarmonyOS：原生存储保存元数据，HUKS 保护 secret。

导出的备份 payload 必须使用本共享模型，不能使用任一平台的表结构。
