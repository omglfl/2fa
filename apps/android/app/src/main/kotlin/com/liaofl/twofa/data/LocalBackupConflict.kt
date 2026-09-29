package com.liaofl.twofa.data

data class LocalBackupConflict(val key: String, val title: String, val localSummary: String, val backupSummary: String)

// 只携带预览与版本指纹，UI 确认之前不写入任何条目。
class LocalBackupConflictException(
    val conflicts: List<LocalBackupConflict>,
    val revision: String,
    val choices: Map<String, String>,
) : IllegalArgumentException("请选择保留本地或使用备份；已删除条目需要明确确认恢复。")
