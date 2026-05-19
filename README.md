# 2FA App

原生多端 2FA 验证器。

Android 是第一个实现目标；后续可扩展到 HarmonyOS、iOS、macOS 和 Windows。

## 仓库结构

- `apps/android/`：Android 原生工程。
- `docs/`：产品和平台规划。
- `docs/design/`：生成式视觉稿和图标概念留档。
- `specs/`：跨平台技术契约。
- `test-vectors/`：所有平台都必须通过的验证数据。

关键备份格式：

- `specs/encrypted-backup-format.md`：本应用跨平台加密备份格式。
- `specs/plaintext-otpauth-export.md`：明文 JSON、`otpauth://` 文本和 2FAS JSON 导入格式。
- `specs/webdav-sync.md`：WebDAV 加密同步和内网明文备份规则。

## 当前实现目标

- Android
- Kotlin
- Jetpack Compose
- 最低支持 Android 10
- 使用 Android SDK 36.1 作为当前 `compileSdk` 基线，`targetSdk = 36`

## 当前功能状态

已实现：

- 手动添加 TOTP/HOTP/Steam 账号。
- 粘贴 `otpauth://` URI 添加 TOTP/HOTP/Steam 账号。
- 扫描相机或本地图库 `otpauth://` 二维码添加 TOTP/HOTP/Steam 账号。
- 扫描或导入 Google Authenticator `otpauth-migration://` 批量迁移二维码。
- 展示验证码和倒计时。
- 圆环式倒计时状态。
- 首页搜索和扫码入口。
- 复制验证码。
- 验证系统生物识别或锁屏密码后显示账号二维码。
- 编辑账号。
- 删除账号前确认，并移入回收站。
- 设置页回收站恢复和彻底删除。
- 加密 JSON 备份导出。
- 明文 JSON 备份导出。
- 自动识别加密 JSON、明文 JSON、`otpauth://` txt 和 2FAS JSON 导入。
- WebDAV 外网/内网地址配置。
- WebDAV 加密快照上传、从远端恢复和待同步失败重试。
- WebDAV 内网手动明文备份到 `2fa/日期_bak/`。
- HOTP 计数器展示和手动递增。
- Steam Guard 5 位字符验证码。
- 启动时使用系统生物识别或锁屏密码解锁。
- Room 本地持久化账号元数据。
- Android Keystore AES-GCM 加密保存 secret。
- `core:totp` 覆盖 Base32、TOTP、HOTP、Steam、`otpauth://` 和 `otpauth-migration://` 解析测试。

未实现：

- 禁止截屏、剪贴板自动清理、WebDAV 冲突详情页。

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
