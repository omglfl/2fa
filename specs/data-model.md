# 数据模型规范

## 目标

定义平台无关的 OTP 账号、密码库和加密备份业务模型。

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

## 密码库分组

密码库分组用于组织网站地址、账号密码和关联的 OTP 账号。平台实现可以使用不同表结构，但必须保持以下业务语义：

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | string | 是 | App 生成的稳定 UUID。 |
| `name` | string | 是 | 分组名称。 |
| `sort_index` | integer | 是 | 用户定义的稳定排序。 |
| `created_at` | timestamp | 是 | UTC 时间戳。 |
| `updated_at` | timestamp | 是 | UTC 时间戳。 |
| `deleted_at` | timestamp | 否 | 分组进入回收站的 UTC 时间戳。为空表示正常分组。 |

分组删除规则：

- 删除分组必须进入回收站，不能直接物理删除。
- `deleted_at` 非空的分组不得出现在普通分组列表、账号列表、搜索结果和导出快照的活动数据中。
- 分组进入回收站时，组内网站地址、账号密码和 OTP 关联应随分组一同隐藏。
- 恢复分组时，必须恢复组内网站地址、账号密码和 OTP 关联的可见性。
- 仅从回收站彻底删除分组时，才允许级联物理删除分组、网站地址、账号密码和 OTP 关联。
- 含账号密码的分组执行删除或彻底删除前，客户端必须要求系统锁屏认证或生物识别认证。

分组内网站地址规则：

- 新增地址追加到组内末尾。编辑名称或地址时保留原 `id`、所属分组和 `sort_index`。地址去除首尾空白后不能为空，名称为空时使用分组名。
- 单独删除地址须经确认，不进入回收站，不影响分组、其他地址、账号密码及 OTP 关联。同步删除规则见 [WebDAV 同步](webdav-sync.md)。

密码库 OTP 关联恢复规则：

- 完整备份和 WebDAV 快照通过 `linked_otp_account_ids` 表示登录项的 OTP 关联。接收端若只能保存单个关联，遇到一个登录项含多个关联时，应在写入前明确提示并停止恢复，避免静默截断。存储能力用例见 `test-vectors/backup-format-cases.json` 的 `vault_link_restore_cases`。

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
