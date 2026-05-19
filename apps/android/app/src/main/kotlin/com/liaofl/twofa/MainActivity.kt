package com.liaofl.twofa

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Bundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.liaofl.twofa.core.totp.Base32
import com.liaofl.twofa.core.totp.OtpAuthUriError
import com.liaofl.twofa.core.totp.OtpAuthUriParseException
import com.liaofl.twofa.core.totp.OtpAuthUriParser
import com.liaofl.twofa.core.totp.TotpAccount
import com.liaofl.twofa.core.totp.TotpAlgorithm
import com.liaofl.twofa.data.SecretCipher
import com.liaofl.twofa.data.TotpAccountRepository
import com.liaofl.twofa.data.TwoFaDatabase
import com.liaofl.twofa.scan.TotpQrScanScreen
import java.io.IOException
import java.time.LocalDate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            TwoFaApp()
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun TwoFaApp() {
    val context = LocalContext.current
    val repository = remember {
        val database = TwoFaDatabase.getInstance(context)
        TotpAccountRepository(
            dao = database.totpAccountDao(),
            secretCipher = SecretCipher(),
        )
    }
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }
    var accounts by remember { mutableStateOf(emptyList<TotpAccount>()) }
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var showAddDialog by rememberSaveable { mutableStateOf(false) }
    var showScanner by rememberSaveable { mutableStateOf(false) }
    var editingAccount by remember { mutableStateOf<TotpAccount?>(null) }
    var deletingAccount by remember { mutableStateOf<TotpAccount?>(null) }
    var backupAction by rememberSaveable { mutableStateOf<BackupAction?>(null) }
    var pendingExportPassword by remember { mutableStateOf<String?>(null) }
    var pendingImportUri by remember { mutableStateOf<Uri?>(null) }
    var nowSeconds by remember { mutableLongStateOf(currentEpochSeconds()) }
    val appVersion = remember(context) { context.appVersionName() }
    val visibleAccounts = accounts.filter { account ->
        val query = searchQuery.trim()
        query.isEmpty() ||
            account.issuer.contains(query, ignoreCase = true) ||
            account.accountName.contains(query, ignoreCase = true)
    }
    val exportBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        val password = pendingExportPassword
        if (uri == null || password == null) {
            pendingExportPassword = null
            return@rememberLauncherForActivityResult
        }
        scope.launch {
            try {
                val backup = repository.exportEncryptedBackup(
                    password = password,
                    appVersion = appVersion,
                )
                context.writeText(uri = uri, text = backup)
                snackbarHostState.showSnackbar("已导出加密备份。")
            } catch (error: IllegalArgumentException) {
                snackbarHostState.showSnackbar(error.message ?: "导出失败。")
            } catch (error: IOException) {
                snackbarHostState.showSnackbar("写入备份文件失败。")
            } finally {
                pendingExportPassword = null
            }
        }
    }
    val importBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            pendingImportUri = uri
            backupAction = BackupAction.Import
        }
    }

    LaunchedEffect(repository) {
        repository.observeAccounts().collect { storedAccounts ->
            accounts = storedAccounts
        }
    }

    LaunchedEffect(Unit) {
        while (true) {
            nowSeconds = currentEpochSeconds()
            delay(1_000)
        }
    }

    MaterialTheme(
        colorScheme = lightColorScheme(
            primary = Color(0xFF1E6BFF),
            secondary = Color(0xFF2F6F52),
            surface = Color(0xFFF8FAFD),
        ),
    ) {
        Surface(modifier = Modifier.fillMaxSize()) {
            if (showScanner) {
                TotpQrScanScreen(
                    onOtpAuthUriScanned = { uri ->
                        scope.launch {
                            try {
                                repository.add(OtpAuthUriParser.parse(uri))
                                showScanner = false
                                snackbarHostState.showSnackbar("已添加扫码账号。")
                            } catch (error: OtpAuthUriParseException) {
                                snackbarHostState.showSnackbar(error.toUserMessage())
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showSnackbar(error.message ?: "扫码内容不合法。")
                            }
                        }
                    },
                    onClose = { showScanner = false },
                )
                return@Surface
            }

            Scaffold(
                snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
                topBar = {
                    TopAppBar(
                        title = {
                            Column {
                                Text(text = "2FA")
                                Text(
                                    text = "${accounts.size} 个账号",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        },
                    )
                },
                floatingActionButton = {
                    FloatingActionButton(onClick = { showAddDialog = true }) {
                        Icon(imageVector = Icons.Filled.Add, contentDescription = "添加账号")
                    }
                },
            ) { contentPadding ->
                HomeContent(
                    accounts = visibleAccounts,
                    totalAccounts = accounts.size,
                    searchQuery = searchQuery,
                    onSearchQueryChange = { searchQuery = it },
                    nowSeconds = nowSeconds,
                    onScan = { showScanner = true },
                    onExportBackup = { backupAction = BackupAction.Export },
                    onImportBackup = { importBackupLauncher.launch(arrayOf("application/json", "text/*", "*/*")) },
                    onEdit = { account -> editingAccount = account },
                    onDelete = { account ->
                        deletingAccount = account
                    },
                    modifier = Modifier.padding(contentPadding),
                )
            }

            if (showAddDialog) {
                AddAccountDialog(
                    onDismiss = { showAddDialog = false },
                    onScan = {
                        showAddDialog = false
                        showScanner = true
                    },
                    onAdd = { account ->
                        scope.launch {
                            try {
                                repository.add(account)
                                showAddDialog = false
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showSnackbar(error.message ?: "添加失败。")
                            }
                        }
                    },
                )
            }

            editingAccount?.let { account ->
                EditAccountDialog(
                    account = account,
                    onDismiss = { editingAccount = null },
                    onUpdate = { updatedAccount ->
                        scope.launch {
                            try {
                                repository.update(updatedAccount)
                                editingAccount = null
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showSnackbar(error.message ?: "更新失败。")
                            }
                        }
                    },
                )
            }

            deletingAccount?.let { account ->
                DeleteAccountDialog(
                    account = account,
                    onDismiss = { deletingAccount = null },
                    onConfirm = {
                        scope.launch {
                            repository.delete(account)
                            deletingAccount = null
                            snackbarHostState.showSnackbar("已删除 ${account.issuer}。")
                        }
                    },
                )
            }

            backupAction?.let { action ->
                BackupPasswordDialog(
                    action = action,
                    onDismiss = {
                        backupAction = null
                        if (action == BackupAction.Import) {
                            pendingImportUri = null
                        }
                    },
                    onConfirm = { password ->
                        when (action) {
                            BackupAction.Export -> {
                                pendingExportPassword = password
                                backupAction = null
                                exportBackupLauncher.launch("twofa-backup-${LocalDate.now()}.json")
                            }

                            BackupAction.Import -> {
                                val uri = pendingImportUri
                                backupAction = null
                                pendingImportUri = null
                                if (uri == null) {
                                    scope.launch { snackbarHostState.showSnackbar("未选择备份文件。") }
                                } else {
                                    scope.launch {
                                        try {
                                            val backupJson = context.readText(uri)
                                            val importedCount = repository.importEncryptedBackup(
                                                json = backupJson,
                                                password = password,
                                            )
                                            snackbarHostState.showSnackbar("已导入 $importedCount 个账号。")
                                        } catch (error: IllegalArgumentException) {
                                            snackbarHostState.showSnackbar(error.message ?: "导入失败。")
                                        } catch (error: IOException) {
                                            snackbarHostState.showSnackbar("读取备份文件失败。")
                                        }
                                    }
                                }
                            }
                        }
                    },
                )
            }
        }
    }
}

@Composable
private fun HomeContent(
    accounts: List<TotpAccount>,
    totalAccounts: Int,
    searchQuery: String,
    onSearchQueryChange: (String) -> Unit,
    nowSeconds: Long,
    onScan: () -> Unit,
    onExportBackup: () -> Unit,
    onImportBackup: () -> Unit,
    onEdit: (TotpAccount) -> Unit,
    onDelete: (TotpAccount) -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier.fillMaxSize(),
    ) {
        HomeHeader(
            searchQuery = searchQuery,
            onSearchQueryChange = onSearchQueryChange,
            onScan = onScan,
            onExportBackup = onExportBackup,
            onImportBackup = onImportBackup,
        )

        if (accounts.isEmpty()) {
            EmptyAccounts(
                title = if (totalAccounts == 0) "还没有验证码" else "没有匹配账号",
                message = if (totalAccounts == 0) {
                    "点击右下角加号，粘贴 otpauth:// 链接，扫描二维码，或手动输入 issuer、账号和 Base32 secret。"
                } else {
                    "换一个 issuer 或账号关键词再试。"
                },
                modifier = Modifier.weight(1f),
            )
        } else {
            AccountList(
                accounts = accounts,
                nowSeconds = nowSeconds,
                onEdit = onEdit,
                onDelete = onDelete,
                modifier = Modifier.weight(1f),
            )
        }
    }
}

@Composable
private fun HomeHeader(
    searchQuery: String,
    onSearchQueryChange: (String) -> Unit,
    onScan: () -> Unit,
    onExportBackup: () -> Unit,
    onImportBackup: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        OutlinedTextField(
            value = searchQuery,
            onValueChange = onSearchQueryChange,
            label = { Text(text = "搜索 issuer 或账号") },
            leadingIcon = {
                Icon(imageVector = Icons.Filled.Search, contentDescription = null)
            },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = onScan,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(text = "扫码添加")
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            TextButton(
                onClick = onExportBackup,
                modifier = Modifier.weight(1f),
            ) {
                Text(text = "导出备份")
            }
            TextButton(
                onClick = onImportBackup,
                modifier = Modifier.weight(1f),
            ) {
                Text(text = "导入备份")
            }
        }
    }
}

@Composable
private fun EmptyAccounts(
    title: String,
    message: String,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 28.dp),
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.SemiBold,
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun AccountList(
    accounts: List<TotpAccount>,
    nowSeconds: Long,
    onEdit: (TotpAccount) -> Unit,
    onDelete: (TotpAccount) -> Unit,
    modifier: Modifier = Modifier,
) {
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, top = 8.dp, end = 16.dp, bottom = 96.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        items(accounts, key = { account -> account.id }) { account ->
            AccountCard(
                account = account,
                nowSeconds = nowSeconds,
                onEdit = { onEdit(account) },
                onDelete = { onDelete(account) },
            )
        }
    }
}

@Composable
private fun AccountCard(
    account: TotpAccount,
    nowSeconds: Long,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    val context = LocalContext.current
    val code = account.currentCode(nowSeconds)
    val remaining = account.secondsRemaining(nowSeconds)
    val progress = remaining.toFloat() / account.periodSeconds.toFloat()

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLowest),
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.Top,
            ) {
                AccountAvatar(label = account.issuer)
                Spacer(modifier = Modifier.width(12.dp))
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Text(
                        text = account.issuer,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = account.accountName,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                IconButton(onClick = onEdit) {
                    Icon(imageVector = Icons.Filled.Edit, contentDescription = "编辑账号")
                }
                IconButton(onClick = onDelete) {
                    Icon(imageVector = Icons.Filled.Delete, contentDescription = "删除账号")
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = formatCode(code),
                        style = MaterialTheme.typography.displaySmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = "${account.algorithm.name} · ${account.digits} 位 · ${account.periodSeconds}s",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    TextButton(onClick = { copyCode(context, account, code) }) {
                        Text(text = "复制验证码")
                    }
                }
                CountdownRing(
                    progress = progress,
                    remainingSeconds = remaining,
                )
            }
        }
    }
}

@Composable
private fun AccountAvatar(label: String) {
    val initial = label.trim().firstOrNull()?.uppercaseChar()?.toString() ?: "#"
    Box(
        modifier = Modifier
            .size(42.dp)
            .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f), CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = initial,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.primary,
        )
    }
}

@Composable
private fun CountdownRing(
    progress: Float,
    remainingSeconds: Int,
) {
    val progressColor = when {
        remainingSeconds <= 5 -> Color(0xFFD97706)
        remainingSeconds <= 10 -> Color(0xFF2F6F52)
        else -> MaterialTheme.colorScheme.primary
    }
    val trackColor = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f)

    Box(
        modifier = Modifier.size(72.dp),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val strokeWidth = 7.dp.toPx()
            val inset = strokeWidth / 2f
            val arcSize = Size(size.width - strokeWidth, size.height - strokeWidth)
            drawArc(
                color = trackColor,
                startAngle = -90f,
                sweepAngle = 360f,
                useCenter = false,
                topLeft = androidx.compose.ui.geometry.Offset(inset, inset),
                size = arcSize,
                style = Stroke(width = strokeWidth, cap = StrokeCap.Round),
            )
            drawArc(
                color = progressColor,
                startAngle = -90f,
                sweepAngle = 360f * progress.coerceIn(0f, 1f),
                useCenter = false,
                topLeft = androidx.compose.ui.geometry.Offset(inset, inset),
                size = arcSize,
                style = Stroke(width = strokeWidth, cap = StrokeCap.Round),
            )
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = remainingSeconds.toString(),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
            )
            Text(
                text = "秒",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun EditAccountDialog(
    account: TotpAccount,
    onDismiss: () -> Unit,
    onUpdate: (TotpAccount) -> Unit,
) {
    var issuer by rememberSaveable(account.id) { mutableStateOf(account.issuer) }
    var accountName by rememberSaveable(account.id) { mutableStateOf(account.accountName) }
    var newSecret by rememberSaveable(account.id) { mutableStateOf("") }
    var digits by rememberSaveable(account.id) { mutableStateOf(account.digits.toString()) }
    var period by rememberSaveable(account.id) { mutableStateOf(account.periodSeconds.toString()) }
    var algorithm by remember(account.id) { mutableStateOf(account.algorithm) }
    var error by rememberSaveable(account.id) { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "编辑账号") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                OutlinedTextField(
                    value = issuer,
                    onValueChange = {
                        issuer = it
                        error = null
                    },
                    label = { Text(text = "Issuer") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = accountName,
                    onValueChange = {
                        accountName = it
                        error = null
                    },
                    label = { Text(text = "账号") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = newSecret,
                    onValueChange = {
                        newSecret = it
                        error = null
                    },
                    label = { Text(text = "新 Base32 secret（留空则不修改）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TotpAlgorithm.entries.forEach { option ->
                        FilterChip(
                            selected = algorithm == option,
                            onClick = { algorithm = option },
                            label = { Text(text = option.name) },
                        )
                    }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    OutlinedTextField(
                        value = digits,
                        onValueChange = {
                            digits = it
                            error = null
                        },
                        label = { Text(text = "位数") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedTextField(
                        value = period,
                        onValueChange = {
                            period = it
                            error = null
                        },
                        label = { Text(text = "周期秒") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                }

                error?.let { message ->
                    Text(
                        text = message,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    try {
                        onUpdate(
                            createUpdatedAccount(
                                account = account,
                                issuer = issuer,
                                accountName = accountName,
                                newSecret = newSecret,
                                algorithm = algorithm,
                                digits = digits,
                                period = period,
                            ),
                        )
                    } catch (inputError: IllegalArgumentException) {
                        error = inputError.message ?: "输入不合法。"
                    }
                },
            ) {
                Text(text = "保存")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(text = "取消")
            }
        },
    )
}

@Composable
private fun DeleteAccountDialog(
    account: TotpAccount,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "删除账号") },
        text = {
            Text(text = "确认删除 ${account.issuer} / ${account.accountName}？此操作不能撤销。")
        },
        confirmButton = {
            Button(onClick = onConfirm) {
                Text(text = "删除")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(text = "取消")
            }
        },
    )
}

@Composable
private fun BackupPasswordDialog(
    action: BackupAction,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var password by rememberSaveable(action.name) { mutableStateOf("") }
    var error by rememberSaveable(action.name) { mutableStateOf<String?>(null) }
    val title = when (action) {
        BackupAction.Export -> "导出加密备份"
        BackupAction.Import -> "导入加密备份"
    }
    val message = when (action) {
        BackupAction.Export -> "设置一个至少 8 位的备份密码。换机恢复时必须使用它。"
        BackupAction.Import -> "输入创建备份时设置的密码。"
    }
    val confirmText = when (action) {
        BackupAction.Export -> "选择保存位置"
        BackupAction.Import -> "导入"
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = {
                        password = it
                        error = null
                    },
                    label = { Text(text = "备份密码") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                error?.let { message ->
                    Text(
                        text = message,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    if (password.length < 8) {
                        error = "备份密码至少需要 8 个字符。"
                    } else {
                        onConfirm(password)
                    }
                },
            ) {
                Text(text = confirmText)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(text = "取消")
            }
        },
    )
}

@Composable
private fun AddAccountDialog(
    onDismiss: () -> Unit,
    onScan: () -> Unit,
    onAdd: (TotpAccount) -> Unit,
) {
    var uri by rememberSaveable { mutableStateOf("") }
    var issuer by rememberSaveable { mutableStateOf("") }
    var accountName by rememberSaveable { mutableStateOf("") }
    var secret by rememberSaveable { mutableStateOf("") }
    var digits by rememberSaveable { mutableStateOf("6") }
    var period by rememberSaveable { mutableStateOf("30") }
    var algorithm by remember { mutableStateOf(TotpAlgorithm.SHA1) }
    var error by rememberSaveable { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "添加验证码") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                OutlinedTextField(
                    value = uri,
                    onValueChange = {
                        uri = it
                        error = null
                    },
                    label = { Text(text = "otpauth:// 链接（可选）") },
                    minLines = 2,
                    modifier = Modifier.fillMaxWidth(),
                )

                Button(
                    onClick = onScan,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(text = "扫描二维码")
                }

                HorizontalDivider()

                OutlinedTextField(
                    value = issuer,
                    onValueChange = {
                        issuer = it
                        error = null
                    },
                    label = { Text(text = "Issuer") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = accountName,
                    onValueChange = {
                        accountName = it
                        error = null
                    },
                    label = { Text(text = "账号") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = secret,
                    onValueChange = {
                        secret = it
                        error = null
                    },
                    label = { Text(text = "Base32 secret") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TotpAlgorithm.entries.forEach { option ->
                        FilterChip(
                            selected = algorithm == option,
                            onClick = { algorithm = option },
                            label = { Text(text = option.name) },
                        )
                    }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    OutlinedTextField(
                        value = digits,
                        onValueChange = {
                            digits = it
                            error = null
                        },
                        label = { Text(text = "位数") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedTextField(
                        value = period,
                        onValueChange = {
                            period = it
                            error = null
                        },
                        label = { Text(text = "周期秒") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                }

                error?.let { message ->
                    Text(
                        text = message,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    try {
                        onAdd(
                            if (uri.isNotBlank()) {
                                OtpAuthUriParser.parse(uri)
                            } else {
                                createManualAccount(
                                    issuer = issuer,
                                    accountName = accountName,
                                    secret = secret,
                                    algorithm = algorithm,
                                    digits = digits,
                                    period = period,
                                )
                            },
                        )
                    } catch (parseError: OtpAuthUriParseException) {
                        error = parseError.toUserMessage()
                    } catch (inputError: IllegalArgumentException) {
                        error = inputError.message ?: "输入不合法。"
                    }
                },
            ) {
                Text(text = "添加")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(text = "取消")
            }
        },
    )
}

private fun createManualAccount(
    issuer: String,
    accountName: String,
    secret: String,
    algorithm: TotpAlgorithm,
    digits: String,
    period: String,
): TotpAccount {
    val parsedDigits = digits.toIntOrNull() ?: throw IllegalArgumentException("位数必须是数字。")
    val parsedPeriod = period.toIntOrNull() ?: throw IllegalArgumentException("周期必须是数字。")

    return TotpAccount(
        issuer = issuer.trim(),
        accountName = accountName.trim(),
        secret = Base32.decode(secret),
        algorithm = algorithm,
        digits = parsedDigits,
        periodSeconds = parsedPeriod,
    )
}

private fun createUpdatedAccount(
    account: TotpAccount,
    issuer: String,
    accountName: String,
    newSecret: String,
    algorithm: TotpAlgorithm,
    digits: String,
    period: String,
): TotpAccount {
    val parsedDigits = digits.toIntOrNull() ?: throw IllegalArgumentException("位数必须是数字。")
    val parsedPeriod = period.toIntOrNull() ?: throw IllegalArgumentException("周期必须是数字。")
    val secret = if (newSecret.isBlank()) {
        account.secret
    } else {
        Base32.decode(newSecret)
    }

    return account.copy(
        issuer = issuer.trim(),
        accountName = accountName.trim(),
        secret = secret,
        algorithm = algorithm,
        digits = parsedDigits,
        periodSeconds = parsedPeriod,
        updatedAtEpochSeconds = currentEpochSeconds(),
    )
}

private fun OtpAuthUriParseException.toUserMessage(): String =
    when (error) {
        OtpAuthUriError.INVALID_URI -> "URI 格式不合法。"
        OtpAuthUriError.INVALID_SCHEME -> "只支持 otpauth:// URI。"
        OtpAuthUriError.UNSUPPORTED_TYPE -> "当前只支持 TOTP，不支持 HOTP。"
        OtpAuthUriError.MISSING_SECRET -> "URI 缺少 secret 参数。"
        OtpAuthUriError.INVALID_SECRET -> "secret 不是合法的 Base32。"
        OtpAuthUriError.MISSING_ISSUER -> "缺少 issuer。"
        OtpAuthUriError.MISSING_ACCOUNT -> "缺少账号 label。"
        OtpAuthUriError.UNSUPPORTED_ALGORITHM -> "只支持 SHA1、SHA256、SHA512。"
        OtpAuthUriError.INVALID_DIGITS -> "位数只支持 6、7、8。"
        OtpAuthUriError.INVALID_PERIOD -> "周期不能小于 10 秒。"
    }

private fun formatCode(code: String): String =
    code.chunked(3).joinToString(" ")

private fun copyCode(context: Context, account: TotpAccount, code: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    clipboard.setPrimaryClip(
        ClipData.newPlainText("${account.issuer} ${account.accountName}", code),
    )
}

private suspend fun Context.writeText(uri: Uri, text: String) = withContext(Dispatchers.IO) {
    contentResolver.openOutputStream(uri)?.bufferedWriter(Charsets.UTF_8).use { writer ->
        requireNotNull(writer) { "Cannot open backup output." }
        writer.write(text)
    }
}

private suspend fun Context.readText(uri: Uri): String = withContext(Dispatchers.IO) {
    contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8).use { reader ->
        requireNotNull(reader) { "Cannot open backup input." }
        reader.readText()
    }
}

@Suppress("DEPRECATION")
private fun Context.appVersionName(): String =
    packageManager.getPackageInfo(packageName, 0).versionName ?: "0.1.0"

private fun currentEpochSeconds(): Long =
    System.currentTimeMillis() / 1000

private enum class BackupAction {
    Export,
    Import,
}
