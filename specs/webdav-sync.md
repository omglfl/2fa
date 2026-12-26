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

自动同步优先使用 `internal_url`，连接失败后使用 `external_url`。内网明文备份只允许使用 `internal_url`，不走外网兜底。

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

## 加密快照的版本保护

手动和自动上传使用相同的版本检查。WebDAV 服务须支持强 ETag 和 HTTP 条件写入。首次配置或切换目录、用户名后，不复用旧版本。完全没有活动数据和 tombstone 时不上传。

1. 上传前读取 `backup.enc.json`。只有收到 HTTP 404 才允许使用 `If-None-Match: *` 创建。
2. 文件已存在时，只有当前强 ETag 与同一地址、用户名下本机上次成功上传或已应用合并的版本一致，才允许使用 `If-Match` 写入。连接测试、浏览预览、取消恢复、明文目录恢复都不能确认加密快照版本。
3. 版本未知、变化、缺失或为弱 ETag，以及条件写入返回 HTTP 409 或 412 时，停止上传，保留本地待同步任务，不更新 `manifest.json`，不得改用另一地址绕过检查。版本冲突时提示先拉取并合并。服务不支持强 ETag 时提示检查服务配置。
4. PUT 响应未给出强 ETag 时，必须重新读取文件。只有密文与本次上传完全一致且读到强 ETag 才确认新版本。上传成功只清除本次快照包含的待同步任务。拉取合并不能清空本地待上传队列。

条件写入兼容用例见 `test-vectors/webdav-write-cases.json`。`condition` 表示预期提交的条件值，缺省时不得 PUT。`accepted` 表示可记录的新版本，缺省时必须停止。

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
- `vault.deleted_vault_tombstones`：账号密码库删除墓碑。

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

删除账号密码库数据时也必须写入 tombstone：

```json
{
  "entity_type": "GROUP",
  "entity_id": "uuid",
  "deleted_at": "2026-05-19T00:00:00Z"
}
```

`entity_type` 允许值：

- `GROUP`：账号密码分组。普通删除分组进入回收站时只写入 `GROUP` tombstone。
- `URL`：分组下的网站地址。
- `LOGIN`：分组下的账号密码。

单独删除网站地址时，只写入目标地址的 `URL` tombstone。常规合并时，本地或远端的有效 `URL` tombstone 均优先于同 ID 地址；没有墓碑时，不用远端地址覆盖仍待上传的本地编辑。

删除含账号分组到回收站时，客户端必须写入 `GROUP` tombstone，隐藏分组和组内账号，但不立刻删除组内数据。删除前必须展示含账号的强确认文案，并通过系统生物识别或设备锁屏验证。

从回收站彻底删除分组时，客户端必须同时写入 `GROUP`、组内 `URL` 和组内 `LOGIN` tombstone，并删除本地分组、网站地址和组内账号。含账号分组彻底删除前也必须通过系统生物识别或设备锁屏验证。

如果删除时 WebDAV 不可达，本地保留待同步记录。后续从 WebDAV 拉取时，若 tombstone 时间不早于远端账号 `updated_at`，删除优先，不能让远端旧账号复活。

## 重试窗口

- `sync_outbox` 中的待同步记录最多自动重试 7 天。
- 超过 7 天仍未成功同步远端时，记录标记为 `EXPIRED`，不再自动重试。
- 删除 tombstone 独立保留 90 天，用于防止旧远端快照恢复已删除账号。
- `sync_outbox` 应保存可展示的操作名称、实体类型、实体 ID、最近失败原因、尝试次数和更新时间，便于用户查看失败详情、复制错误信息、立即重试或清除已放弃记录。

## 合并规则

- 普通合并必须保留本地回收站、分组子项及关联。活动快照中缺少某一行不能视为彻底删除指令。
- 删除 tombstone 优先于旧账号数据。
- 同 secret 的账号视为同一密钥。
- HOTP counter 不能回退；冲突时应保留较大值。
- 普通字段冲突按 `updated_at` 新者优先。

## 冲突确认

从 WebDAV 恢复前，客户端必须先下载并解密远端快照，和本地快照进行冲突检测。只有本地和远端同一条数据都在上次成功同步后更新，且内容不同，才视为需要用户确认的冲突。

以下数据可参与冲突确认：

- 同一 OTP 账号 id 或同一 secret 在本地和远端都存在，但展示字段或计数器不同。
- 同一账号密码分组 id 在本地和远端都存在，但名称或排序不同。
- 同一账号密码 id 在本地和远端都存在，但标题、用户名、密码、备注、所属分组、排序或关联 OTP 不同。

单边更新不是冲突，不需要确认，应按更新时间自动合并；本地较新则保留本地，远端较新则应用远端。当前网站地址没有独立 `updated_at`，不得进入冲突确认。

存在冲突时不得直接覆盖。客户端必须逐条展示本地和远端内容对比，让用户为每条冲突选择保留本地或远端版本，并提供一键全部选择本地、一键全部选择远端。默认选中规则：

- 本地和远端都有 `updated_at` 时，默认选中 `updated_at` 更晚的一侧。

账号密码冲突对比不得直接明文展示密码，只展示密码是否相同。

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
