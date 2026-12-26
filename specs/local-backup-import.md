# 本地完整备份合并导入

## 范围

各客户端从本地文件导入完整明文或加密备份时，采用合并导入。本规则不改变 WebDAV 同步或内网明文备份的显式覆盖恢复，也不改变仅含 OTP 的外部迁移格式。

## 文件识别与兼容

- 完整备份的 payload 包含 `schema_version: 1`、`accounts`、`vault`。明文使用 `com.liaofl.2fa.webdav-sync.plaintext`，加密使用 `com.liaofl.2fa.webdav-sync`。
- 本地文件选择器识别 `com.liaofl.2fa.backup` 和 `com.liaofl.2fa.webdav-sync` 后进入密码输入流程，验证并解密后再解析内容。
- 旧版 macOS 使用 `com.liaofl.2fa.backup.plaintext` 或 `com.liaofl.2fa.backup` 封装完整数据。若明文或解密后的 payload 含 `vault`，即使缺少 `schema_version`，也要按完整备份预览和导入。仅含 OTP 的旧文件保持原导入流程。
- `vault` 必须是对象。`groups`、`urls`、`logins`、`deleted_vault_tombstones` 存在时必须为数组。结构损坏时拒绝导入，不得丢弃密码库后仅写入 OTP。登录项备注导出使用 `notes`，导入兼容旧字段 `note`。兼容用例见 `test-vectors/backup-format-cases.json`。

## 合并规则

- 本机独有条目保持不变；备份独有条目新增；内容相同的条目跳过（单独的创建、更新时间差异不构成冲突）。
- 备份中的 OTP、分组、网站、账号删除 tombstone 不执行，也不保存为本机删除指令。
- OTP 按 id 或 secret 匹配，去重保留本地 id；密码库分组、网站和账号按 id 匹配。不同 id 的同名密码库条目不自动视为同一条目。
- 内容不同的条目逐项确认，默认保留本地；选择备份才覆盖，不根据更新时间自动选择备份。
- 本地回收站或 tombstone 表明条目已删除时，必须显示“恢复”选择；默认不恢复。恢复后移除对应本地 tombstone。
- 保留父分组删除状态时，不导入该分组的子条目。确认恢复父条目后出现的子条目冲突，继续确认后才提交，整个过程不提前写入。
- OTP 去重后将导入账号的关联映射到最终 id；未恢复的 OTP 不建立关联。
- 若目标 OTP 已被其他账号占用，单独确认是否转移关联；默认保留原账号关联，导入账号不占用该 OTP。
- 同一备份包含重复 OTP secret、重复实体身份、多账号占用同一 OTP，或者 id 与 secret 指向不同本地 OTP 时，拒绝整体导入。
- 冲突摘要不得显示密码或 OTP secret 明文，只显示是否相同。
- 写入条目使用本次导入时间作为更新时间；覆盖现有条目保留其创建时间。

## 保存与并发

- 预览和冲突选择阶段不更改持久化数据。
- 确认时重新检查本地快照；本地数据发生变化时废弃旧选择，重新确认。
- Android 在同一 Room 事务内完成规划复核、加密条目写入、关联调整、tombstone 清理和同步队列更新；任一步失败回滚。
- HarmonyOS 先构造独立完整候选快照，整体加密保存成功后才替换页面状态；保存失败恢复 Preferences 原值，不显示成功，允许重试。
- 全部跳过时不新增同步任务；有实际写入才加入 `BACKUP_IMPORT` 队列。
- 不修改 WebDAV 配置及远端同步成功时间。

## 实现与验证

- 共同算法位于 Rust core `local_import`；通过现有 snapshot facade 的 `mode: LOCAL_IMPORT` 明确选择独立本地导入语义，绝不回退到 WebDAV 合并。
- `test-vectors/local-backup-merge-cases.json` 是两端和 Rust 共用的行为用例。
- 本地导入失败、确认前不写入、保存完成前不提示成功，由平台回归补充验证。
