# HarmonyOS 客户端

原生 HarmonyOS 版本，使用 ArkTS 和 ArkUI 实现。

## 当前状态

已完成 API 23 工程骨架：

- Stage 模型工程结构。
- 首页基础 UI：验证码、密码库、设置三个页签。
- 基础 OTP 数据模型。
- 与 Android 当前布局方向一致的验证码卡片和圆环倒计时占位。

未实现：

- TOTP/HOTP/Steam 真实计算。
- `otpauth://` 导入解析。
- 本地持久化。
- HUKS secret 加密。
- 扫码导入。
- WebDAV 同步。
- 备份导入导出。
- 生物识别解锁。

## 本机环境

当前按本机已安装环境初始化：

```text
DevEco Studio: /Applications/DevEco-Studio.app
DevEco Studio 版本: 6.1.0
SDK: /Applications/DevEco-Studio.app/Contents/sdk/default
HarmonyOS API: 23
OpenHarmony API: 23
hvigor: 6.23.6
ohpm: 6.1.1.830
Node: /Applications/DevEco-Studio.app/Contents/tools/node/bin/node
```

## 导入方式

使用 DevEco Studio 打开：

```text
/Users/liaofulin/git-rep/2fa-app/apps/harmony
```

签名材料、本地 SDK 路径和 IDE 缓存不要提交到 Git。

## 命令行构建

DevEco 的 `ohpm` 需要使用 DevEco 自带 Node：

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
entry/build/default/outputs/default/entry-default-unsigned.hap
```
