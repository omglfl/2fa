# Rust Core 迁移计划

## 目标

将 Android 和 HarmonyOS 当前重复维护的 OTP 协议核心迁移到共享 Rust core。Rust core 只承载平台无关的协议、解析、编码、备份兼容和合并判断逻辑；平台存储、安全能力、UI、系统 API 和网络请求仍由各端原生实现负责。

Rust core 是跨平台行为实现之一，不是新的产品契约源。权威顺序仍为：

```text
specs/ -> test-vectors/ -> docs/platform-matrix.md -> docs/product-plan.md -> README.md
```

## 本机环境基线

当前本机已具备 Rust core 开发和 Android/HarmonyOS native 接入所需主要工具。

| 工具 | 版本 | 路径 | 作用 | 卸载方式 |
| --- | --- | --- | --- | --- |
| Rust | `rustc 1.95.0` | `/Users/liaofulin/.cargo/bin/rustc` | Rust 编译器 | `rustup self uninstall` |
| Cargo | `cargo 1.95.0` | `/Users/liaofulin/.cargo/bin/cargo` | Rust 构建和依赖管理 | 随 Rust 卸载 |
| `rustfmt` | 随 Rust | `/Users/liaofulin/.cargo/bin/rustfmt` | Rust 格式化 | 随 Rust 卸载 |
| `clippy` | 随 Rust | `/Users/liaofulin/.cargo/bin/cargo-clippy` | Rust 静态检查 | 随 Rust 卸载 |
| `cargo-ndk` | `4.1.2` | `/Users/liaofulin/.cargo/bin/cargo-ndk` | Android Rust `.so` 交叉编译 | `cargo uninstall cargo-ndk` |
| UniFFI CLI | `0.31.1` | `/Users/liaofulin/.cargo/bin/uniffi-bindgen` | Android Kotlin binding 生成 | `cargo uninstall uniffi` |
| `cbindgen` | `0.29.3` | `/Users/liaofulin/.cargo/bin/cbindgen` | HarmonyOS C ABI 头文件生成 | `cargo uninstall cbindgen` |
| Android NDK | `29.0.14206865` | `/Users/liaofulin/Library/Android/sdk/ndk/29.0.14206865` | Android native 编译链 | SDK Manager 卸载或删除目录 |
| Android SDK CMake | `3.22.1` | `/Users/liaofulin/Library/Android/sdk/cmake/3.22.1` | Android SDK 内置 CMake/Ninja | SDK Manager 卸载或删除目录 |
| Homebrew CMake | `4.3.3` | `/opt/homebrew/opt/cmake` | HarmonyOS/C++ 构建 | `brew uninstall cmake` |
| Homebrew Ninja | `1.13.2` | `/opt/homebrew/opt/ninja` | CMake 构建执行器 | `brew uninstall ninja` |
| protobuf/protoc | `35.0` | `/opt/homebrew/opt/protobuf` | 可选 protobuf 代码生成 | `brew uninstall protobuf` |
| DevEco Studio | `6.1.0` | `/Applications/DevEco-Studio.app` | HarmonyOS IDE 和 SDK | 删除 App |
| OpenHarmony clang | SDK bundled | `/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native/llvm/bin/aarch64-unknown-linux-ohos-clang` | HarmonyOS native 编译器 | 随 DevEco 卸载 |
| `hdc` | SDK bundled | `/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/toolchains/hdc` | HarmonyOS 设备调试 | 随 DevEco 卸载 |

已安装 Rust target：

```text
aarch64-apple-darwin
aarch64-linux-android
armv7-linux-androideabi
x86_64-linux-android
aarch64-unknown-linux-ohos
```

## 迁移边界

### 纳入 Rust core

- `Base32` 编码和解码。
- `HOTP`、`TOTP` 和 Steam Guard OTP 生成。
- `otpauth://` 解析和格式化。
- `otpauth-migration://` Google Authenticator 迁移二维码解析。
- 明文 JSON、`otpauth://` 文本、2FAS JSON 等导入格式的字段校验和平台无关转换。
- 加密备份容器的 KDF 参数校验、AES-GCM 容器解析和 payload 编解码。
- WebDAV snapshot 的平台无关结构校验、冲突检测和合并决策。
- 与 `specs/` 和 `test-vectors/` 对齐的错误码、默认值和兼容性规则。

### 不纳入 Rust core

- Android Room、Compose state、CameraX、ML Kit。
- Android Keystore、Apple Keychain、Windows DPAPI、HarmonyOS HUKS 等平台密钥能力。
- HarmonyOS ArkUI 页面、首选项存储和平台文件 API。
- WebDAV HTTP 请求、认证、重试调度和后台任务。
- 扫码、图库选择、剪贴板、系统通知和解锁交互。
- 用户冲突确认 UI。Rust 只返回冲突项和默认选择建议。

## 目录规划

新增共享 Rust workspace：

```text
core/rust/
  Cargo.toml
  crates/
    twofa-core/
      Cargo.toml
      src/
        lib.rs
        model.rs
        error.rs
        base32.rs
        hotp.rs
        totp.rs
        steam.rs
        otpauth_uri.rs
        google_migration.rs
        backup.rs
        import.rs
        sync.rs
        webdav.rs
        facade.rs
      tests/
        vectors.rs
        import_webdav.rs
        sync.rs
        facade.rs
  bindings/
    android/
      README.md
      twofa_core.udl
    harmony/
      README.md
      include/
      src/
```

Android 仍保留 Kotlin facade：

```text
apps/android/core/totp/
```

HarmonyOS 仍保留 ArkTS facade：

```text
apps/harmony/entry/src/main/ets/core/
```

页面层只依赖 facade，不直接依赖 Rust binding。

## FFI API 契约

跨平台 FFI 初期优先使用 JSON 字符串作为边界格式，降低 Android UniFFI 和 HarmonyOS C ABI/N-API 的模型不一致风险。JSON 字段必须以 `specs/` 为准，不使用 Android Room entity 或 HarmonyOS 页面 state。

核心 API：

```text
twofa_generate_otp(account_json, epoch_seconds) -> result_json
twofa_seconds_remaining(account_json, epoch_seconds) -> result_json
twofa_parse_otpauth_uri(uri) -> result_json
twofa_format_otpauth_uri(account_json) -> result_json
twofa_parse_google_migration(uri) -> result_json
twofa_decode_plaintext_import(text) -> result_json
twofa_decode_encrypted_backup(document_json, password) -> result_json
twofa_encode_encrypted_backup(payload_json, password) -> result_json
twofa_build_webdav_conflicts(local_snapshot_json, remote_snapshot_json, last_sync_json) -> result_json
twofa_merge_webdav_snapshot(local_snapshot_json, remote_snapshot_json, decisions_json) -> result_json
```

统一成功返回：

```json
{
  "ok": true,
  "value": {}
}
```

统一错误返回：

```json
{
  "ok": false,
  "error": {
    "code": "INVALID_SECRET_BASE32",
    "message_key": "invalid_secret_base32",
    "detail": "optional non-sensitive detail"
  }
}
```

约束：

- `code` 必须稳定，供 Android/HarmonyOS 映射本地化提示。
- `detail` 不得包含 OTP secret、账号密码、WebDAV 密码、备份密码或验证码。
- Rust panic 不得跨 FFI 边界。所有对外函数必须捕获 panic 并转为错误返回。
- C ABI 返回字符串必须明确释放函数，例如 `twofa_string_free(ptr)`。
- FFI 初期避免跨边界传复杂生命周期对象，优先使用一次性 JSON 输入输出。

## 当前实现状态

已完成纯 Rust core 和 JSON facade 的第一版实现，暂未接入 Android 或 HarmonyOS native binding。

已实现：

- `Base32`、`HOTP`、`TOTP`、Steam Guard OTP。
- `SHA1`、`SHA256`、`SHA512`。
- `otpauth://` 解析和格式化。
- Google Authenticator `otpauth-migration://` 解析。
- 明文 JSON、`otpauth://` 文本、2FAS JSON、WebDAV 全量明文备份解析。
- 加密备份和 WebDAV 加密快照的 PBKDF2 + AES-GCM 编解码。
- OTP 导入去重、覆盖、HOTP counter 不回退规则。
- WebDAV snapshot 冲突检测、用户选择合并、删除 tombstone 优先级、7 天同步重试和 30 天回收站保留窗口。
- 面向后续 FFI 的 JSON facade：`twofa_generate_otp`、`twofa_parse_otpauth_uri`、`twofa_decode_encrypted_backup`、`twofa_build_webdav_conflicts` 等。
- 测试和迁移用 CLI：`twofa_core_cli`，用于在 Android JVM 单元测试中调用 Rust JSON facade 做差异比对。

已验证：

```bash
cd core/rust
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test

cd apps/android
./gradlew :core:totp:test
./gradlew :app:testDebugUnitTest
./gradlew :app:assembleDebug
```

Android 当前已补充共享向量兼容测试：

- `apps/android/core/totp/src/test/.../SharedVectorCompatibilityTest.kt` 直接读取 `test-vectors/rfc4226.json`、`rfc6238.json`、`steam-otp-cases.json`、`otpauth-uri-cases.json` 和 `google-authenticator-migration-cases.json`。
- `apps/android/core/totp/src/test/.../RustFacadeDifferentialTest.kt` 通过 `twofa_core_cli` 直接比对 Android Kotlin 与 Rust facade 的 OTP 生成、剩余秒数、`otpauth://` 解析/格式化、Google Authenticator migration 解析结果。
- `apps/android/app/src/test/.../BackupCodecCompatibilityTest.kt` 直接读取 `test-vectors/backup-format-cases.json` 和 `plaintext-otpauth-export-cases.json`。
- `apps/android/app/src/test/.../RustBackupDifferentialTest.kt` 通过 `twofa_core_cli` 直接比对 Android 与 Rust 的明文导入、WebDAV 明文恢复、WebDAV 冲突规划、普通加密备份互解和 WebDAV 加密快照互解。
- `apps/android/app/src/test/.../WebDavClientCompatibilityTest.kt` 覆盖 WebDAV 根路径规范化和远端路径拼接规则。
- `apps/android/app/src/test/.../WebDavConflictPlannerTest.kt` 覆盖冲突只确认双方同时变更、默认选择更新时间较晚项、密码摘要不泄漏明文。

Android Gradle 已将 `../../test-vectors` 注册为 `:core:totp:test` 和 `:app:testDebugUnitTest` 的输入，测试向量变化会触发相关测试重新执行。

尚未完成：

- Android UniFFI binding、Gradle native 构建任务和 Kotlin facade 替换。
- HarmonyOS C ABI/N-API wrapper、CMake/Hvigor native 构建和 ArkTS facade 替换。
- Android/HarmonyOS 与 Rust facade 的 native 接入后自动 differential test。
- 平台层错误码到中文提示词的映射表。

## 安全和内存规则

- Rust core 不负责平台持久化安全，不能替代 Android Keystore 或 HarmonyOS HUKS。
- Rust core 会在内存中处理 secret，这是协议计算必需，不得宣传为存储安全增强。
- 不得在日志、错误、测试输出和 panic message 中输出 secret。
- 涉及 secret、密码、解密 payload 的临时 buffer 优先使用 `zeroize` 清理。
- AES-GCM 必须先验证 authentication tag，再解析 payload。
- 损坏备份、密码错误、格式错误都不能部分导入。
- WebDAV 冲突对比不得返回明文账号密码字段用于 UI 展示，只能返回密码是否相同或需要替换的最终决策数据。

## 阶段 1：Rust workspace 和纯 Rust 骨架

任务：

- 新建 `core/rust` workspace 和 `twofa-core` crate。
- 配置 `edition = "2021"` 或更高稳定 edition。
- 增加 `cargo fmt`、`cargo clippy`、`cargo test` 命令说明。
- 建立错误类型、结果包装、JSON 序列化基础设施。
- 建立 test vector 读取工具。

验收：

```bash
cd core/rust
cargo fmt --check
cargo clippy --all-targets --all-features
cargo test
```

## 阶段 2：OTP 算法核心

任务：

- 迁移 `Base32`。
- 迁移 `HOTP`。
- 迁移 `TOTP`。
- 迁移 Steam Guard OTP。
- 支持 `SHA1`、`SHA256`、`SHA512`。
- 使用现有 test vectors 做 Rust 测试。

测试数据：

- `test-vectors/rfc4226.json`
- `test-vectors/rfc6238.json`
- `test-vectors/steam-otp-cases.json`

验收：

- Rust core 对上述测试向量全部通过。
- Android 当前 `:core:totp:test` 仍通过。
- HarmonyOS 暂不替换，只作为行为对照。

## 阶段 3：URI 和迁移二维码解析

任务：

- 迁移 `otpauth://` parser。
- 迁移 `otpauth://` formatter。
- 迁移 Google Authenticator migration parser。
- 优先使用 `prost`/protobuf 生成或保留手写解析二选一，选择后固定到文档。
- 统一 Rust 错误码，并映射到 Android/HarmonyOS 本地提示。

测试数据：

- `test-vectors/otpauth-uri-cases.json`
- `test-vectors/google-authenticator-migration-cases.json`

验收：

- Rust core 解析结果与现有 specs 和测试向量一致。
- Android Kotlin parser 与 Rust parser 做 differential test。
- HarmonyOS ArkTS parser 与 Rust parser 做 differential test。

## 阶段 4：Android UniFFI 接入 PoC

方案：

- Rust core 编译为 `cdylib`。
- 使用 UniFFI 生成 Kotlin binding。
- `apps/android/core/totp` 保留现有 Kotlin facade API。
- facade 内部调用 Rust binding，Android app 层继续依赖 `:core:totp`。

任务：

- 配置 Android Rust 交叉编译。
- 支持 ABI：
  - `arm64-v8a`
  - `armeabi-v7a`
  - `x86_64`
- 生成 Android `.so`。
- 生成 Kotlin binding。
- 在 Gradle 中增加可重复执行的 Rust build/bindgen 任务。
- 先只替换 `generateOtp`，保留旧 Kotlin parser。
- 增加 feature flag 或 facade 回退策略，便于 native 接入失败时快速回退。

建议输出目录：

```text
apps/android/core/totp/src/main/jniLibs/<abi>/libtwofa_core.so
apps/android/core/totp/src/main/kotlin/com/liaofl/twofa/core/rust/
```

验收：

```bash
cd apps/android
JAVA_HOME=/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home ./gradlew :core:totp:test
JAVA_HOME=/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home ./gradlew :app:assembleDebug
```

同时验证：

- 真机验证码展示不变。
- HOTP counter 行为不变。
- Steam 验证码不变。
- app 层无 Rust binding 直接依赖。

## 阶段 5：HarmonyOS C ABI/N-API 接入 PoC

方案：

- Rust core 编译为 HarmonyOS 可加载的 `cdylib`。
- 通过 `cbindgen` 生成 C 头文件。
- 使用 C++/N-API 封装 Rust C ABI。
- ArkTS `OtpCore.ets` 和 `GoogleAuthenticatorMigrationParser.ets` 调用 native wrapper。
- 页面层继续只依赖 ArkTS facade。

建议目录：

```text
apps/harmony/entry/src/main/cpp/
  CMakeLists.txt
  napi_init.cpp
  twofa_core_bridge.cpp
  include/
    twofa_core.h
```

任务：

- 先做最小 PoC：ArkTS 调 Rust 生成一个固定 TOTP。
- 明确 native module 名称和 ArkTS import 方式。
- 定义 C ABI 字符串返回和释放规则。
- 捕获 Rust panic 并转为错误 JSON。
- 接入 `generateOtp`。
- 接入 `parseOtpAuthUri`。
- 接入 `parseGoogleAuthenticatorMigrationUri`。

验收：

```bash
cd apps/harmony
PATH=/Applications/DevEco-Studio.app/Contents/tools/node/bin:$PATH \
DEVECO_SDK_HOME=/Applications/DevEco-Studio.app/Contents/sdk \
/Applications/DevEco-Studio.app/Contents/tools/hvigor/hvigor/bin/hvigor.js assembleHap --mode module -p module=entry@default --no-daemon
```

同时验证：

- HarmonyOS 真机验证码刷新不变。
- 添加账号、扫码导入、WebDAV 恢复后的验证码展示不变。
- ArkTS 页面层没有直接处理 Rust 指针或 native 内存。

## 阶段 6：双端逐步替换 facade

替换顺序：

1. `generateOtp` 和 `secondsRemaining`。
2. `parseOtpAuthUri`。
3. `formatOtpAuthUri`。
4. `parseGoogleAuthenticatorMigrationUri`。
5. 明文导入解析。
6. 加密备份 codec。
7. WebDAV snapshot 冲突检测和合并决策。

每替换一项必须：

- 保留同名平台 facade。
- 保留或补充对应平台测试。
- 跑 Rust test vectors。
- 跑 Android 构建。
- 跑 HarmonyOS 构建。
- 确认 UI 提示词仍由平台层负责。

## 阶段 7：备份格式和 WebDAV snapshot

Rust core 可以负责：

- 加密备份容器 encode/decode。
- 明文 payload JSON 校验。
- 明文 JSON、`otpauth://` 文本、2FAS JSON 导入识别。
- WebDAV snapshot 结构校验。
- tombstone 优先级判断。
- HOTP counter 不回退判断。
- 冲突项生成。
- 根据用户 decisions 生成合并后的平台无关 snapshot。

平台层继续负责：

- 文件选择、系统分享、导入导出 UI。
- 备份密码输入和系统验证。
- WebDAV HTTP 请求。
- 事务写入本地数据库或本地存储。
- 冲突确认页面展示。
- 内网明文备份的二次确认。

测试数据：

- `test-vectors/backup-format-cases.json`
- `test-vectors/plaintext-otpauth-export-cases.json`

补充建议：

- 为 WebDAV tombstone、冲突确认、HOTP counter 合并增加 test vectors。
- 覆盖 Android 与 HarmonyOS 双端互导的真实样例。

验收：

- Rust core 通过备份格式测试向量。
- Android 现有备份导入导出测试通过。
- HarmonyOS 备份兼容行为与 Android 和 specs 一致。
- Android/HarmonyOS 从同一份 WebDAV 加密快照恢复结果一致。

## 阶段 8：收敛和清理

任务：

- 删除或降级 Kotlin/ArkTS 中重复的协议算法实现。
- 保留平台 facade、模型转换和错误映射。
- 更新 `docs/platform-matrix.md`、`README.md` 和必要构建说明。
- 在 AGENTS.md 中记录 Rust core 目录职责和环境基线。
- 明确 Rust core 只实现 specs，不改变 specs 权威顺序。

验收：

- Rust、Android、HarmonyOS 三侧测试通过。
- 没有新增明文 secret 存储字段。
- 平台密钥能力未泄漏到 Rust 备份格式或共享数据模型。
- Android/HarmonyOS UI 和提示词保持原生实现。

## 回退策略

- 每个阶段单独 commit。
- Android facade 保留旧 Kotlin 实现到 Rust 替换稳定后再删除。
- HarmonyOS facade 保留旧 ArkTS 实现到 native 接入稳定后再删除。
- 如果 native 加载失败，调试阶段允许使用旧实现兜底；正式 release 前必须决定是否保留兜底。
- 备份 codec 替换前必须先保证旧格式和新实现完全互通。

## 风险和处理

- HarmonyOS native module 接入风险最高，必须先做 `generateOtp` PoC。
- UniFFI 可以降低 Android binding 成本，但 HarmonyOS 仍需要 C ABI 或 N-API wrapper。
- JSON FFI 简单可靠，但有序列化开销；如性能不足，再考虑 typed ABI。
- TOTP、URI、迁移二维码行为变更必须同步更新 `specs/` 和 `test-vectors/`。
- Rust core 错误信息可以平台本地化，但错误码必须稳定。
- 加密备份迁移必须避免把 Android Keystore 或 HarmonyOS HUKS 设计带入跨平台格式。
- FFI 边界会复制 secret，必须避免日志和错误泄漏。

## 推荐执行顺序

1. 建立 Rust workspace 和基础 CI 命令。
2. 完成 `Base32`、`HOTP`、`TOTP`、Steam OTP。
3. 完成 `otpauth://` 和 Google migration parser。
4. Android 通过 UniFFI 做 `generateOtp` PoC。
5. HarmonyOS 通过 C ABI/N-API 做 `generateOtp` PoC。
6. 双端逐步替换 parser/formatter/import facade。
7. 迁移备份格式和 WebDAV snapshot 平台无关逻辑。
8. 清理重复实现并更新文档。
