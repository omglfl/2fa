# Agent Instructions

## 仓库目的

本仓库用于规划并实现一个原生多端 2FA 验证器。Android 是第一个客户端，但不能把 Android 代码当作跨平台产品契约；跨平台行为以 `specs/` 为准，并由 `test-vectors/` 验证。

## 文档语言

- 文档正文使用中文维护。
- 技术名词、协议名、标准名保留英文，例如 `TOTP`、`RFC 6238`、`otpauth://`。
- 字段名、JSON key、代码标识、路径保留英文，例如 `issuer`、`account_name`、`specs/totp.md`。
- `test-vectors/*.json` 是机器可读测试数据，key 保持英文。

## 文档职责

- `README.md`：项目入口和当前实现目标。
- `docs/product-plan.md`：产品目标、MVP 范围、非目标、路线图、成功标准。
- `docs/platform-matrix.md`：平台技术栈、最低系统版本、本地存储和安全 API 映射。
- `docs/rust-core-migration-plan.md`：Rust core 迁移边界、环境、FFI/API、验证和接入计划。
- `specs/data-model.md`：平台无关的账号和备份数据模型语义。
- `specs/totp.md`：`RFC 6238` 的 TOTP 行为规范。
- `specs/hotp.md`：`RFC 4226` 的 HOTP 行为规范和计数器规则。
- `specs/steam-otp.md`：Steam Guard 5 位字符验证码生成规则。
- `specs/otpauth-uri.md`：`otpauth://` 解析、默认值和校验规则。
- `specs/google-authenticator-migration.md`：`otpauth-migration://` 批量迁移二维码解析规则。
- `specs/encrypted-backup-format.md`：跨平台加密备份容器、KDF、加密算法和导入规则。
- `specs/plaintext-otpauth-export.md`：明文 JSON 备份、`otpauth://` 文本和 2FAS JSON 导入规则。
- `specs/webdav-sync.md`：WebDAV 双地址、加密快照、删除 tombstone、7 天重试和内网明文备份规则。
- `specs/security-model.md`：敏感数据边界、解锁、剪贴板、备份和威胁模型。
- `test-vectors/rfc6238.json`：所有平台必须通过的 TOTP 用例。
- `test-vectors/rfc4226.json`：所有平台必须通过的 HOTP 用例。
- `test-vectors/steam-otp-cases.json`：所有平台必须通过的 Steam Guard 用例。
- `test-vectors/otpauth-uri-cases.json`：所有平台必须通过的 URI 解析用例。
- `test-vectors/google-authenticator-migration-cases.json`：Google Authenticator 迁移二维码解析用例。
- `test-vectors/backup-format-cases.json`：备份兼容性用例。
- `test-vectors/plaintext-otpauth-export-cases.json`：明文 JSON、`otpauth://` 文本和 2FAS JSON 导入兼容性用例。

权威顺序：`specs/` -> `test-vectors/` -> `docs/platform-matrix.md` -> `docs/product-plan.md` -> `README.md`。

## 实现规则

- Android、HarmonyOS、iOS、macOS、Windows 都优先使用原生 UI。
- 共享 specs、protocols、test vectors，不强行共享 UI 代码。
- 不要让 Android 的 Room entity、Compose state 或平台 API 变成跨平台模型。
- 平台密钥能力不能泄漏到加密备份格式中。Android Keystore、Apple Keychain、Windows DPAPI、HarmonyOS HUKS 都只属于各自平台。
- 如果 TOTP、URI 解析或备份兼容性行为变化，必须同步更新对应 spec 和 test vector。

## Android 基线

- Kotlin
- Jetpack Compose
- Android Gradle Plugin 9.2.0
- Gradle Wrapper 9.4.1
- KSP 2.3.7
- `minSdk = 29`
- `compileSdk = 36.1`
- `targetSdk = 36`
- SDK Build Tools 36.0.0
- Room 2.8.4
- CameraX 1.5.3
- ML Kit Barcode Scanning 17.3.0 bundled model
- Lifecycle Runtime Compose 2.10.0
- OkHttp 4.12.0，用于 WebDAV 自定义 HTTP 方法。

如果 SDK 版本变化，同时更新 `docs/platform-matrix.md` 和构建文件。

AGP 9.x 默认启用 built-in Kotlin。Android 模块不要再应用 `org.jetbrains.kotlin.android` / `kotlin-android` 插件；纯 JVM 模块可以继续使用 `org.jetbrains.kotlin.jvm`。Compose 模块保留 `org.jetbrains.kotlin.plugin.compose`。

Android 持久化规则：

- Room entity 可以属于 Android 实现细节，不能覆盖 `specs/data-model.md`。
- Room schema 输出在 `apps/android/app/schemas/`，数据库结构变化时必须提交新 schema。
- OTP secret 必须经 Android Keystore 保护的 AES-GCM key 加密后再写入 Room。
- Room 表不得新增明文 secret 字段。
- 扫码只作为输入方式；扫到 `otpauth://` 后必须走 `OtpAuthUriParser`。

## Rust core 基线

- Rust core 位于 `core/rust/`，当前只承载平台无关协议、解析、备份兼容、WebDAV snapshot 和合并判断逻辑。
- Rust core 不是新的产品契约源，行为仍以 `specs/` 和 `test-vectors/` 为准。
- Rust core 不负责 Android Keystore、HarmonyOS HUKS、Room、ArkTS 存储、UI、网络请求、扫码、剪贴板或系统解锁。
- `core/rust/crates/twofa-core/src/bin/twofa_core_cli.rs` 是测试和迁移用 JSON facade CLI，用于 Android JVM differential test；不要把它当作正式客户端运行入口。
- Android 的 `RustFacadeDifferentialTest` 和 `RustBackupDifferentialTest` 会调用本机 `cargo` 与 Rust CLI 比对当前 Kotlin/Android 实现结果。修改这些测试覆盖的行为时，要同步更新 Rust、Android、spec 和 test vector。

Rust core 验证命令：

```bash
cd core/rust
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

## 本机 Android 环境

除非用户明确要求，否则保持全局 Java 为 JDK 8：

```text
JAVA_HOME=/Library/Java/JavaVirtualMachines/zulu-8.jdk/Contents/Home
```

已安装 JDK：

```text
JDK 8:  /Library/Java/JavaVirtualMachines/zulu-8.jdk/Contents/Home
JDK 17: /Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home
JDK 21: /Library/Java/JavaVirtualMachines/zulu-21.jdk/Contents/Home
```

Android 构建和 SDK 命令行工具只在当前命令中显式使用 JDK 17：

```bash
cd apps/android
JAVA_HOME=/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home ./gradlew :core:totp:test
JAVA_HOME=/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home ./gradlew :app:assembleDebug
```

`apps/android/gradle.properties` 已设置项目级 `org.gradle.java.home=/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home`。这是工程局部配置，不改变系统 `JAVA_HOME`。

Android SDK 路径：

```text
/Users/liaofulin/Library/Android/sdk
```

shell 启动配置已经设置 `ANDROID_HOME`、`ANDROID_SDK_ROOT`，并把 `platform-tools` 和 `emulator` 加入 `PATH`。`sdkmanager` 和 `avdmanager` 是 zsh alias，会临时使用 JDK 17，不改变默认 Java。

环境检查：

```bash
java -version              # 应保持 JDK 8
/usr/libexec/java_home -v 17
adb version
sdkmanager --version
```

## 文件放置

- 产品和平台规划：`docs/`
- 跨平台技术契约：`specs/`
- 机器可读兼容性数据：`test-vectors/`
- 共享 Rust core：`core/rust/`
- 未来平台源码：`apps/<platform>/`
