# 2FA App

原生多端 2FA 验证器。

Android 是第一个实现目标；后续可扩展到 HarmonyOS、iOS、macOS 和 Windows。

## 仓库结构

- `apps/android/`：Android 原生工程。
- `docs/`：产品和平台规划。
- `docs/design/`：生成式视觉稿和图标概念留档。
- `specs/`：跨平台技术契约。
- `test-vectors/`：所有平台都必须通过的验证数据。

## 当前实现目标

- Android
- Kotlin
- Jetpack Compose
- 最低支持 Android 10
- 使用 Android SDK 36.1 作为当前 `compileSdk` 基线，`targetSdk = 36`

## 当前功能状态

已实现：

- 手动添加 TOTP 账号。
- 粘贴 `otpauth://` URI 添加 TOTP 账号。
- 扫描 `otpauth://` 二维码添加 TOTP 账号。
- 展示验证码和倒计时。
- 圆环式倒计时状态。
- 首页搜索和扫码入口。
- 复制验证码。
- 编辑账号。
- 删除账号前确认。
- 加密备份导出。
- 加密备份导入。
- Room 本地持久化账号元数据。
- Android Keystore AES-GCM 加密保存 secret。
- `core:totp` 覆盖 Base32、TOTP、`otpauth://` 解析测试。

未实现：

- 应用解锁。

## Android 构建

全局 Java 保持 JDK8；`apps/android/gradle.properties` 已把本工程 Gradle 固定到本机 JDK17：

```bash
cd apps/android
./gradlew :core:totp:test
./gradlew :app:assembleDebug
```

连接真机后安装：

```bash
./gradlew :app:installDebug
```

debug APK 输出位置：

```text
apps/android/app/build/outputs/apk/debug/app-debug.apk
```

## 设计留档

- Android UI mockup: `docs/design/android-ui-mockup.png`
- App icon concept: `docs/design/app-icon-concept.png`
