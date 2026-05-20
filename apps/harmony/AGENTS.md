# HarmonyOS Agent Instructions

## 工程定位

`apps/harmony/` 是原生 HarmonyOS 客户端工程。Android 代码只能作为实现参考，不能作为跨平台契约；跨平台行为以仓库根目录 `specs/` 和 `test-vectors/` 为准。

## 技术基线

- UI：ArkUI。
- 语言：ArkTS。
- 工程模型：Stage 模型。
- DevEco Studio：6.1.0。
- SDK：HarmonyOS / OpenHarmony API 23。
- hvigor：6.23.6。
- ohpm：6.1.1.830。
- 命令行构建时 `DEVECO_SDK_HOME` 指向 `/Applications/DevEco-Studio.app/Contents/sdk`，不要指向 `sdk/default`。

如果 SDK 或 hvigor 版本变化，需要同步更新：

- `apps/harmony/README.md`
- `docs/platform-matrix.md`
- 根目录 `AGENTS.md`

## 实现规则

- OTP、URI、备份、同步语义必须对齐 `specs/`。
- HarmonyOS 页面和状态模型不能反向污染跨平台 specs。
- secret 后续必须使用 HUKS 或平台密钥服务保护，不能明文持久化。
- 本工程不共享 Android UI 代码；只复用需求、规格和测试向量。
