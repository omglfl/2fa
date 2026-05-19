# WebDAV 同步规范

## 目标

WebDAV 同步用于在用户自有 WebDAV 存储中保存 2FA App 数据。自动同步必须使用加密快照；内网明文备份必须由用户手动确认。

## 地址

配置包含两行地址：

- `external_url`：WebDAV 外网地址。
- `internal_url`：WebDAV 内网地址。

两者至少填写一个。程序处理地址时必须忽略 query 和 fragment，只按 URL path 判断目录。去掉末尾 `/` 后，如果最后一段不是 `2fa`，则自动使用并创建 `2fa/` 子目录；如果最后一段已经是 `2fa`，直接使用该目录。

配置可以包含 `allow_untrusted_https`。默认值必须为 `false`。仅当用户显式开启该选项时，客户端才允许连接证书链或主机名不受系统信任的 HTTPS WebDAV 服务。该选项对 `internal_url` 和 `external_url` 都生效，只应用于用户自有 WebDAV 或自签名证书环境，不得作为默认行为。

WebDAV 登录密码和同步加密密码必须保存在本机安全存储中。编辑配置时如果密码字段留空，必须保留已保存的密码。查看已保存密码前必须通过系统生物识别或设备锁屏验证。

自动同步优先使用 `internal_url`，失败后使用 `external_url`。内网明文备份只允许使用 `internal_url`，不走外网兜底。

## 远端文件

自动同步目录：

```text
2fa/
  manifest.json
  backup.enc.json
```

`manifest.json` 不包含 secret、账号密码或验证码，只包含同步元信息。`backup.enc.json` 是加密快照，保存：

- OTP 账号配置和 secret。
- HOTP counter。
- Steam Guard 配置。
- 账号密码库数据。
- 删除 tombstone。

远端不保存实时验证码。验证码由本地根据 secret、算法、周期或 counter 生成。

## 加密快照

WebDAV 自动同步快照格式：

```json
{
  "format": "com.liaofl.2fa.webdav-sync",
  "version": 1,
  "kdf": {
    "name": "PBKDF2-HMAC-SHA256",
    "iterations": 600000,
    "salt": "base64url"
  },
  "cipher": {
    "name": "AES-256-GCM",
    "nonce": "base64url",
    "tag": "base64url"
  },
  "payload": "base64url"
}
```

payload 解密后为 JSON：

- `accounts`：当前有效 OTP 账号。
- `deleted_otp_tombstones`：删除墓碑。
- `vault.groups`：账号密码分组。
- `vault.urls`：分组地址。
- `vault.logins`：账号密码和关联 OTP id。

同步加密密码与 WebDAV 登录密码必须分开。WebDAV 登录密码和同步加密密码只保存在本机，并由平台密钥能力保护。

## 删除和离线

删除 OTP 账号时必须写入 tombstone：

```json
{
  "account_id": "uuid",
  "secret_hash": "sha256(secret)",
  "deleted_at": "2026-05-19T00:00:00Z"
}
```

如果删除时 WebDAV 不可达，本地保留待同步记录。后续从 WebDAV 拉取时，若 tombstone 时间不早于远端账号 `updated_at`，删除优先，不能让远端旧账号复活。

## 重试窗口

- `sync_outbox` 中的待同步记录最多自动重试 7 天。
- 超过 7 天仍未成功同步远端时，记录标记为 `EXPIRED`，不再自动重试。
- 删除 tombstone 独立保留 90 天，用于防止旧远端快照恢复已删除账号。

## 合并规则

- 删除 tombstone 优先于旧账号数据。
- 同 secret 的账号视为同一密钥。
- HOTP counter 不能回退；冲突时应保留较大值。
- 普通字段冲突按 `updated_at` 新者优先。

## 内网明文备份

内网明文备份是手动动作，不参与自动同步、不进入 `sync_outbox`、失败后不重试。

远端目录：

```text
2fa/
  yyyy-MM-dd_HHmmss_bak/
    accounts.otpauth.txt
    accounts.json
    twofa-plaintext.json
```

执行前必须提示明文风险。明文备份可以包含 OTP secret 和账号密码，因此只能上传到 `internal_url`。
