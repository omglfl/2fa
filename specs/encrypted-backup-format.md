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

## 基于密码的加密

MVP 使用用户提供的备份密码进行加密。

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
