# 平台矩阵

## 支持平台

| 平台 | UI | 语言 | 本地存储 | secret 保护 | 解锁 |
| --- | --- | --- | --- | --- | --- |
| Android | Jetpack Compose | Kotlin | Room, DataStore | Android Keystore | BiometricPrompt |
| HarmonyOS | ArkUI | ArkTS | 原生存储 | HUKS 或平台密钥服务 | 系统生物识别 / 凭据 |
| iOS | SwiftUI | Swift | SQLite 或 SwiftData | Keychain, CryptoKit | LocalAuthentication |
| macOS | SwiftUI | Swift | SQLite 或 SwiftData | Keychain, CryptoKit | LocalAuthentication |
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

HarmonyOS 当前是工程初始化阶段。后续必须使用 HUKS 或平台密钥服务保护 secret，不能明文持久化。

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
