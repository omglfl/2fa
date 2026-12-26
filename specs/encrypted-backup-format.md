# 加密备份格式

## 目标

任一支持平台都可以导出和导入同一种加密备份文件。

备份格式不能依赖 Android Keystore、Apple Keychain、Windows DPAPI 或 HarmonyOS HUKS。

## 容器

备份是 UTF-8 编码的 JSON 文档。

```json
{
  "format": "com.liaofl.2fa.backup",
  "version": 1,
  "created_at": "2026-01-01T00:00:00Z",
  "kdf": {
    "name": "PBKDF2-HMAC-SHA256",
    "iterations": 600000,
    "salt": "base64"
  },
  "cipher": {
    "name": "AES-256-GCM",
    "nonce": "base64",
    "tag": "base64"
  },
  "payload": "base64"
}
```

## 明文 Payload

解密后的 payload 是 JSON：

```json
{
  "accounts": [],
  "exported_by": {
    "platform": "android",
    "app_version": "0.1.0"
  }
}
```

账号字段遵循 `specs/data-model.md`。

账号内的 `secret` 字节在 JSON payload 中使用 `secret_base32` 表示；时间戳字段使用 UTC ISO-8601 字符串：

```json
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
```

## 基于密码的加密

MVP 使用用户提供的备份密码进行加密。备份密码和 WebDAV 同步加密密码按原值的 UTF-8 编码校验，最少 8 字节，不裁剪首尾空格。长度边界见 `test-vectors/backup-format-cases.json` 的 `password_length_cases`。

默认参数：

- KDF: `PBKDF2-HMAC-SHA256`
- iterations: `600000`
- cipher: `AES-256-GCM`
- nonce: 12 个随机字节
- salt: 至少 16 个随机字节

当所有目标平台都有可接受支持后，可以增加 Argon2id。

## 导入规则

- 拒绝未知的 `format`。
- 拒绝不支持的未来 major version。
- 必须先验证 GCM authentication，再解析 payload。
- 损坏备份不能部分导入。
- 通过 issuer、account name 和 secret hash 检测重复账号。

## 必须通过的测试

所有平台实现必须通过 `test-vectors/backup-format-cases.json`。

## 本地完整备份恢复

包含密码库的完整备份从本地文件导入时，遵循 [本地完整备份合并导入](local-backup-import.md)。默认合并、忽略备份删除记录，冲突及恢复已删除条目需要确认；保存完成后才报告成功。
