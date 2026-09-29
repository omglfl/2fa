# 2FA App

原生多端 2FA 验证器。

Android 是第一个实现目标；HarmonyOS 和 macOS 已实现原生客户端核心功能，当前进度与验证边界见各客户端 README，后续可扩展到 iOS 和 Windows。

## 仓库结构

- `apps/android/`：Android 原生工程。
- `apps/harmony/`：HarmonyOS 原生工程。
- `apps/macos/`：macOS 原生工程。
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
- 删除密码库分组进入回收站；空分组直接确认，含账号分组需要系统验证，回收站内可恢复或彻底删除。
- 设置页回收站恢复和彻底删除。
- 加密 JSON 备份导出。
- 明文 JSON 备份导出。
- 自动识别加密 JSON、明文 JSON、`otpauth://` txt 和 2FAS JSON 导入。
- WebDAV 外网/内网地址配置。
- WebDAV 加密快照上传、从远端恢复和待同步失败重试。
- WebDAV 从远端恢复时展示冲突对比，并逐条选择本地或远端版本。
- WebDAV 内网手动明文备份到 `2fa/日期_bak/`。
- HOTP 计数器展示和手动递增。
- Steam Guard 5 位字符验证码。
- 启动时使用系统生物识别或锁屏密码解锁。
- Room 本地持久化账号元数据。
- Android Keystore AES-GCM 加密保存 secret。
- `core:totp` 覆盖 Base32、TOTP、HOTP、Steam、`otpauth://` 和 `otpauth-migration://` 解析测试。

未实现：

- 禁止截屏、剪贴板自动清理。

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

release APK 签名使用本机私有配置，不提交 keystore 和密码。创建 `apps/android/keystore.properties`：

```properties
storeFile=/Users/liaofulin/git-rep/2fa-app/apps/android/twofa-release.jks
storePassword=你的密码
keyAlias=twofa
keyPassword=你的密码
```

生成 release APK：

```bash
cd apps/android
./gradlew :app:assembleRelease
```

release APK 输出位置：

```text
apps/android/app/build/outputs/apk/release/app-release.apk
```

如果没有创建 `keystore.properties`，Gradle 只会生成未签名的 `app-release-unsigned.apk`，用于检查 release 构建是否可通过。

## HarmonyOS 构建

HarmonyOS 工程位于 `apps/harmony/`，当前基线是 DevEco Studio 6.1.0、HarmonyOS/OpenHarmony API 23、hvigor 6.23.6。

命令行构建需要使用 DevEco 自带 Node 和 SDK：

```bash
cd apps/harmony
mkdir -p node_modules/@ohos
ln -sfn /Applications/DevEco-Studio.app/Contents/tools/hvigor/hvigor node_modules/@ohos/hvigor
ln -sfn /Applications/DevEco-Studio.app/Contents/tools/hvigor/hvigor-ohos-plugin node_modules/@ohos/hvigor-ohos-plugin
PATH=/Applications/DevEco-Studio.app/Contents/tools/node/bin:$PATH \
DEVECO_SDK_HOME=/Applications/DevEco-Studio.app/Contents/sdk \
/Applications/DevEco-Studio.app/Contents/tools/hvigor/hvigor/bin/hvigor.js assembleHap --mode module -p module=entry@default --no-daemon
```

输出位置：

```text
apps/harmony/entry/build/default/outputs/default/entry-default-unsigned.hap
```

## 设计留档

- Android UI mockup: `docs/design/android-ui-mockup.png`
- App icon concept: `docs/design/app-icon-concept.png`
