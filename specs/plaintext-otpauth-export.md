# 明文备份与外部导入格式

## 目标

定义无需密码的明文备份 JSON，以及外部验证器迁移文件的导入规则。

该格式不替代 `specs/encrypted-backup-format.md`。它是明文迁移文件，任何拿到文件的人都可以生成验证码。

## 明文 JSON 导出格式

- 文件必须使用 UTF-8 编码。
- 导出文件扩展名建议为 `.json`。
- `format` 必须为 `com.liaofl.2fa.backup.plaintext`。
- `payload` 中的账号字段必须与 `specs/encrypted-backup-format.md` 解密后的 payload 账号字段一致。

示例：

```json
{
  "format": "com.liaofl.2fa.backup.plaintext",
  "version": 1,
  "created_at": "2026-01-01T00:00:00Z",
  "payload": {
    "accounts": [
      {
        "id": "00000000-0000-4000-8000-000000000001",
        "issuer": "Example",
        "account_name": "alice@example.com",
        "secret_base32": "JBSWY3DPEHPK3PXP",
        "token_type": "TOTP",
        "algorithm": "SHA1",
        "digits": 6,
        "period_seconds": 30,
        "counter": 0,
        "favorite": false,
        "sort_index": 0,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z"
      }
    ],
    "exported_by": {
      "platform": "android",
      "app_version": "0.1.0"
    }
  }
}
```

## otpauth 文本导入兼容

- 允许导入 UTF-8 文本文件。
- 每行一个 `otpauth://` 或 `otpauth-migration://` URI。
- `otpauth-migration://` 一行可以展开为多个账号。
- 空行和以 `#` 开头的注释行可以忽略。
- URI 必须遵循 `specs/otpauth-uri.md` 或 `specs/google-authenticator-migration.md`。

## 2FAS JSON 导入兼容

允许导入 2FAS 明文备份 JSON。

识别规则：

- 根对象存在 `services` 数组。
- 每个 service 优先读取 `otp.link`，并按 `specs/otpauth-uri.md` 解析。
- 如果 `otp.link` 不存在，使用 `secret`、`otp.issuer` 或 `name`、`otp.account` 或 `otp.label` 构建账号。
- `otp.tokenType` 支持 `TOTP`、`HOTP` 和 `STEAM`；其他类型跳过。

## 导入规则

- 自动识别加密 JSON、明文 JSON、`otpauth://` 文本、`otpauth-migration://` 文本、2FAS JSON。
- 加密 JSON 必须输入正确备份密码。
- 明文 JSON 不需要密码。
- 文件格式无法识别时必须拒绝导入。
- 重复账号检测规则与加密备份一致：使用 issuer、account name 和 secret hash。

## 兼容性说明

`otpauth://` 文本、`otpauth-migration://` 文本和 2FAS JSON 是外部导入兼容格式。本应用默认明文导出使用明文 JSON，不再默认导出 txt。

## 必须通过的测试

所有平台实现必须通过 `test-vectors/plaintext-otpauth-export-cases.json`。

## 本地完整备份恢复

包含密码库的完整备份从本地文件导入时，遵循 [本地完整备份合并导入](local-backup-import.md)。默认合并、忽略备份删除记录，冲突及恢复已删除条目需要确认；保存完成后才报告成功。
