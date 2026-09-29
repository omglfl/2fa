# 平台矩阵

## 支持平台

| 平台 | UI | 语言 | 本地存储 | secret 保护 | 解锁 |
| --- | --- | --- | --- | --- | --- |
| Android | Jetpack Compose | Kotlin | Room, DataStore | Android Keystore | BiometricPrompt |
| HarmonyOS | ArkUI | ArkTS | 原生存储 | HUKS 或平台密钥服务 | 系统生物识别 / 凭据 |
| iOS | SwiftUI | Swift | SQLite 或 SwiftData | Keychain, CryptoKit | LocalAuthentication |
| macOS | SwiftUI | Swift | SQLite | Keychain, CryptoKit AES-GCM | LocalAuthentication |
| Windows | WinUI 3 | C# | SQLite | DPAPI 或 Credential Locker | Windows Hello |

## Android 基线

- Android Gradle Plugin: 9.2.0。
- Gradle Wrapper: 9.4.1。
- KSP: 2.3.7。
- `compileSdk`: 36.1。
- `targetSdk`: 36。
- `minSdk`: 29。
- 最低系统：Android 10。
- SDK Build Tools: 36.0.0。
- Room: 2.8.4。
- CameraX: 1.5.3。
- ML Kit Barcode Scanning: 17.3.0 bundled model。
- Lifecycle Runtime Compose: 2.10.0。
- OkHttp: 4.12.0，用于 WebDAV 自定义 HTTP 方法。

Android 当前实现使用 Room 保存账号元数据，使用 Android Keystore 生成 AES-GCM key 加密 OTP secret。数据库只保存 `encrypted_secret` 和 `secret_iv`，不保存明文 secret。

## HarmonyOS 基线

- DevEco Studio: 6.1.0。
- SDK: HarmonyOS / OpenHarmony API 23。
- hvigor: 6.23.6。
- ohpm: 6.1.1.830。
- Node: DevEco Studio bundled Node 18.20.1。
- 命令行 SDK 根目录: `/Applications/DevEco-Studio.app/Contents/sdk`。
- UI: ArkUI。
- 语言: ArkTS。
- 工程模型: Stage 模型。

HarmonyOS 已实现验证码、密码库、备份导入导出、系统身份验证和 WebDAV 同步。Preferences 保存 AES-256-GCM 密文，数据密钥由 HUKS 主密钥包裹；支持旧版本密钥迁移。功能范围、自动同步调度和验证边界见 [HarmonyOS 客户端](../apps/harmony/README.md)。

## macOS 基线

- 最低系统：macOS 13。
- UI：SwiftUI，必要的系统集成使用 AppKit bridge。
- 工程模型：Swift Package 构建原生 `.app`。
- 运行模式：状态栏常驻，通过 `LSUIElement` 和 accessory activation policy 隐藏程序坞图标。
- Core：通过 C ABI 静态链接共享 Rust core，Swift bridge 负责类型映射、错误码和返回字符串释放。
- 本地存储：SQLite，使用 `PRAGMA user_version` 管理 schema，并启用 WAL。
- secret 保护：Keychain 保存仅限本机、解锁后可用的 256-bit 主密钥；CryptoKit AES-GCM 加密后仅把 ciphertext、nonce 和 tag 写入 SQLite。

macOS 当前已实现状态栏菜单、后台常驻、毛玻璃主窗口、`LocalAuthentication` 启动和闲置解锁，以及基于 `NSCollectionView` 复用机制的虚拟账号列表。账号列表已接入安全仓库，并仅对可见行按需解密 secret；支持 TOTP/HOTP/Steam 实时验证码、倒计时、HOTP 计数器、搜索、复制后自动清理、手动新增和编辑、`otpauth://` 剪贴板/文本文件/系统 URL 导入、收藏和稳定排序。二维码导入支持摄像头和本地图片，使用原生 AVFoundation/Vision，并支持 `otpauth-migration://` 批量解析、导入预览和元数据重复检测。账号迁移二维码由 Rust core 格式化 `otpauth://` 并通过 Core Image 本地渲染，每次展示前必须再次完成 `LocalAuthentication`，关闭或锁定后立即释放。账号删除前会确认并移入回收站；回收站界面支持多选、全选、批量恢复和经过不可恢复确认的批量彻底删除，全程只读取账号元数据。密码库已支持分组、网址、AES-GCM 加密登录项、单登录单 OTP 关联、密码复制后自动清理和分组回收站；含密码分组删除或彻底删除前必须再次完成系统认证。全量备份包含 OTP 账号、密码库分组、网址、登录密码和 OTP 关联，支持共享格式的加密/明文 JSON 导出，并自动识别加密/明文 JSON、`otpauth://` 文本和 2FAS JSON 导入；加密编解码由 Rust core 完成，导入前预览、过滤重复数据并重映射冲突 ID，备份密码不保存。后续界面独立实现，视觉风格参考 `copy-app`，不复制或依赖其组件。

macOS WebDAV 当前支持内外网双地址、Keychain 凭据、连接测试、内网优先和外网兜底、加密全量快照与 manifest 上传，以及下载、解密、逐条冲突选择和单事务恢复。不受信任 HTTPS 仅可显式开启且默认为关闭。OTP 和密码库删除 tombstone 已写入 schema v3 并随快照上传，远端墓碑通过 Rust merge 阻止旧数据复活；删除和恢复 outbox 会记录失败次数、7 天过期状态，界面支持详情、重试与清理，tombstone 在 90 天后清理。启用后会在数据变化 5 秒后自动同步，并每 15 分钟重试。内网明文备份支持三文件时间目录、目录浏览和恢复。设置中心、登录时启动、应用图标和 Developer ID/公证/DMG 脚本已接入；正式签名公证和真实 WebDAV 兼容验证仍需要外部证书及服务器凭据。

## 共享资产

- 产品需求放在 `docs/`。
- 跨平台技术契约放在 `specs/`。
- 跨平台验证数据放在 `test-vectors/`。

## 平台边界

- UI 实现属于各平台。
- 安全密钥存储属于各平台。
- 相机和二维码扫描属于各平台。
- 数据库实现可以不同，但必须映射到 `specs/data-model.md`。
- 备份格式必须平台无关。

## 兼容性说明

- Android 与 HarmonyOS 不共享 UI 代码。
- iOS 与 macOS 可以共享 Swift package，用于 TOTP、URI 解析、备份加密和模型。
- Windows 按同一套 specs 用 C# 实现，不依赖移动端代码。
