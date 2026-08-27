# macOS 客户端

macOS 客户端采用 SwiftUI-first 架构，最低支持 macOS 13。当前已实现原生状态栏菜单、隐藏程序坞、单实例毛玻璃主窗口、虚拟账号列表、系统解锁和安全本地存储模块。

Rust core 通过 `CTwoFaCore` C ABI 模块和 `TwoFaCoreBridge` 类型化 Swift 模块接入。Swift 层负责 JSON 编解码和 Rust 返回字符串释放，不在平台层重复实现 OTP 算法。

安全本地存储使用 Keychain 保存 256-bit 主密钥，通过 CryptoKit AES-GCM 加密 OTP secret，并在 SQLite 中保存账号元数据和密文。列表查询只返回不含 secret 的元数据；仅加载指定账号时才解密 secret。账号支持移入回收站、恢复和彻底删除。

主窗口在 `LocalAuthentication` 解锁后加载账号元数据，仅为可见列表行按需解密并生成 TOTP/HOTP/Steam 验证码。当前支持搜索、复制后 30 秒自动清理、HOTP 计数器递增、手动新增和编辑、从剪贴板或文本文件导入 `otpauth://`、系统直接打开 `otpauth://`、收藏和稳定排序。二维码导入可使用摄像头或本地图片，支持 `otpauth://` 和 Google Authenticator `otpauth-migration://`，批量导入前会展示预览并跳过已存在的账号。账号迁移二维码在每次展示前要求再次通过系统认证，关闭展示或锁定 App 后立即释放。账号删除前会确认并移入回收站；回收站支持多选、全选、批量恢复和经过二次确认的批量彻底删除。

密码库支持分组、网址新增/编辑/删除、登录项搜索与 AES-GCM 加密、关联一个 OTP 账号、密码复制后 30 秒自动清理，以及分组和登录项回收站、恢复和彻底删除。删除或彻底删除登录密码前会再次要求系统认证。SQLite schema 通过 `PRAGMA user_version = 3` 管理升级。

备份与恢复支持使用共享 Rust core 导出 Argon2id + AES-256-GCM 加密 JSON，也可在明确警告后导出明文 JSON。快照包含未删除的 OTP 账号、密码库分组、网址、明文登录密码和 OTP 关联；整个 payload 加密后才写入加密备份文件。导入会自动识别加密/明文 JSON、`otpauth://` 文本、Google Authenticator migration 文本和 2FAS JSON，解密和格式校验完成后展示数据数量，过滤重复数据并重映射冲突 ID 和 OTP 关联；全部敏感字段预加密成功后通过单个 SQLite 事务写入，失败时整体回滚。备份密码不落盘。

WebDAV 已支持内网/外网双地址、Rust core 地址规范化、Basic Authentication、连接测试、内网优先和外网失败兜底、加密快照与 manifest 上传，以及远端快照下载、解密和原子恢复。WebDAV 用户名、登录密码和同步加密密码合并保存在单个 Keychain 项中；为避免旧版三个独立项的 ACL 连续弹出授权，升级后不自动读取旧项，用户需重新输入一次两个密码。身份验证后可短时查看。不受信任 HTTPS 默认为关闭。OTP 删除会保存 secret SHA-256 tombstone，密码库删除会保存 GROUP、URL 和 LOGIN tombstone；同步快照携带这些墓碑，Rust merge 会应用远端墓碑以阻止旧数据复活。两端同时修改时逐条展示本地/远端摘要，可单项选择或一键全部选择本地/远端。内网明文备份创建时间目录并上传三个明文文件，支持目录浏览和恢复。删除和恢复操作进入 outbox，界面可查看错误、重试并清理 7 天过期项；tombstone 在 90 天后清理。启用自动同步后，数据变化会延迟 5 秒上传，并每 15 分钟重试。

设置中心统一提供登录时启动、安全说明、自动同步、备份和 WebDAV 入口。App bundle 包含应用图标；`package_dmg.sh` 支持 Developer ID hardened runtime 签名、DMG、公证和 staple。

## 实现约束

- 所有可能增长的数据列表必须虚拟化，不使用 `VStack` 一次性创建全部行。
- 账号等高频长列表使用 `NSCollectionView` 或 `NSTableView` 的原生复用机制，并封装给 SwiftUI 使用。
- 列表行保持固定高度；图片、二维码等重资源在离开可视区域后必须主动释放。
- 界面视觉参考 `copy-app` 的双主题、毛玻璃、紧凑工具栏和单层列表，但不复制或依赖其组件。

## 构建

```bash
./apps/macos/scripts/build.sh
```

产物位于 `apps/macos/build/2FA.app`。

本机自签名 DMG（开发和打包固定使用钥匙串中的 `CopyApp Local`）：

```bash
./apps/macos/scripts/package_dmg.sh
```

自签名包不能提交 Apple 公证，其他 Mac 默认不会信任，仅用于本机开发和受控环境分发。

## 测试

```bash
./apps/macos/scripts/test.sh
```

测试直接读取仓库根目录的 RFC 6238、RFC 4226、Steam、`otpauth://`、Google Authenticator migration、加密备份、WebDAV 冲突/墓碑和明文/2FAS 导入共享向量，并运行独立安全存储自检。存储自检使用临时数据库和注入密钥，不写入真实 Keychain；覆盖加密往返、错误密钥、明文落盘检查、HOTP 计数器、收藏、排序、回收站、恢复、彻底删除、数据库重开、密码库快照和原子事务回滚。

仅安装 Command Line Tools 时无法运行 XCTest，脚本会继续执行不依赖 XCTest 的两组独立自检。
