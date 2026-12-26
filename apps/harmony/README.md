# HarmonyOS 客户端

原生 HarmonyOS 版本，使用 ArkTS 和 ArkUI 实现。

## 当前状态

当前已接入共享 Rust core 和原生平台能力：

- TOTP/HOTP/Steam 实时验证码、倒计时、手动添加编辑、搜索、收藏、排序、二维码展示。
- 相机和图片扫码、`otpauth://` 与 Google Authenticator 迁移导入。
- 密码库分组、网站、登录密码、OTP 关联、同组重复账号覆盖确认及回收站。
- 加密/明文备份文件导入导出，支持 `otpauth://` 文本和 2FAS JSON。
- 系统身份验证解锁与敏感操作验证。
- 本地读取失败时提供重试及完整备份覆盖恢复，先验证身份、校验并预览备份，再加密归档原始存储；归档或保存失败不替换数据。异常恢复后重新设置 WebDAV，普通导入仍按 [本地备份合并规则](../../specs/local-backup-import.md) 执行。
- Preferences 保存 AES-256-GCM 密文；数据密钥由不可导出的 HUKS 主密钥包裹，旧版 Preferences 密钥自动迁移。迁移先验证并持久化包裹密钥，再删除旧密钥；解密失败不覆盖原数据。
- WebDAV 双地址、内网优先/外网兜底、连接测试、加密快照上传下载、冲突选择、删除 tombstone、内网明文备份与目录恢复。恢复先保存候选快照，成功后才更新页面；上传前先保存待同步状态。
- 应用前台且解锁后，数据变更 5 秒后自动上传加密快照；失败静默记录，15 分钟后重试，超过 7 天标为已放弃。上传期间的新编辑保留在队列中；恢复冲突待确认时暂停自动上传。
- 同步详情支持操作、实体、尝试次数、更新时间、错误展示、复制、立即重试和清除已放弃记录。
- 导入、删除与关联操作在保存完成后提示成功；保存失败时整份数据回滚到最近成功落盘的快照。扫码创建 OTP 与关联密码账号一次保存。
- 重新解锁读取前等待已入队保存完成；进入后台立即清空敏感状态并使旧加载、认证和扫码回调失效。旧会话保存完成不关闭新表单，上传回调不改写新会话队列。旧格式账号解析失败时保留原记录并拒绝加载。
- 敏感文本只复制到本机。30 秒后根据系统剪贴板变更次数判断是否仍是本次复制，无需读取剪贴板内容。其他应用复制相同文本也会保留。
- 取消解锁后可手动重试，重新进入前台才再次自动请求认证。备份密码按[跨平台备份规范](../../specs/encrypted-backup-format.md)校验，输错可在同一文件上重试。文件选择期间锁定只保留所选 URI，解锁后须再次确认。

## 验证

主机回归执行真实 ArkTS 数据层与页面业务方法，设备服务由测试替身提供：

```bash
/Applications/DevEco-Studio.app/Contents/tools/node/bin/node --test apps/harmony/tests/functional-parity.test.cjs
```

以上命令从仓库根目录执行。可通过 `HARMONY_TYPESCRIPT` 指定其他安装位置的 TypeScript 模块。覆盖本地加密与旧密钥迁移、旧格式损坏保护、保存与读取交错、连续保存回滚、后台加载与认证、扫码及表单跨会话回调、导入/删除/关联保存失败、剪贴板内容替换、同步重试窗口、上传并发编辑、恢复及上传落盘失败、服务器配置切换、连接兜底和重复账号确认。

HAP 构建与主机回归不代替真机验收。发布前需要在设备上验证 HUKS 包裹/解包与旧版本升级、系统身份认证、相机/图库扫码，并使用真实 WebDAV 服务验证上传下载和双端备份互通。本次环境未连接鸿蒙设备。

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
