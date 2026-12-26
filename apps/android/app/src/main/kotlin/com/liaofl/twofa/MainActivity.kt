package com.liaofl.twofa

import android.app.Activity
import android.app.KeyguardManager
import android.content.ContextWrapper
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import android.provider.Settings
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGesturesAfterLongPress
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.FloatingActionButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import androidx.annotation.DrawableRes
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.room.withTransaction
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.liaofl.twofa.core.rust.RustOtpCore
import com.liaofl.twofa.core.totp.Base32
import com.liaofl.twofa.core.totp.OtpAuthImportParser
import com.liaofl.twofa.core.totp.OtpAuthUriError
import com.liaofl.twofa.core.totp.OtpAuthUriFormatter
import com.liaofl.twofa.core.totp.OtpAuthUriParseException
import com.liaofl.twofa.core.totp.OtpType
import com.liaofl.twofa.core.totp.TotpAccount
import com.liaofl.twofa.core.totp.TotpAlgorithm
import com.liaofl.twofa.data.BackupImportFormat
import com.liaofl.twofa.data.DuplicateOtpSecretException
import com.liaofl.twofa.data.LocalBackupConflictException
import com.liaofl.twofa.data.LocalBackupImportPreview
import com.liaofl.twofa.data.SecretCipher
import com.liaofl.twofa.data.SyncOutboxItem
import com.liaofl.twofa.data.TotpAccountRepository
import com.liaofl.twofa.data.TwoFaDatabase
import com.liaofl.twofa.data.VaultGroup
import com.liaofl.twofa.data.VaultGroupUrl
import com.liaofl.twofa.data.VaultLogin
import com.liaofl.twofa.data.VaultRepository
import com.liaofl.twofa.data.WebDavConflictChoice
import com.liaofl.twofa.data.WebDavConflictItem
import com.liaofl.twofa.data.WebDavPlaintextBackupFolder
import com.liaofl.twofa.data.WebDavPullPreview
import com.liaofl.twofa.data.WebDavSyncConfig
import com.liaofl.twofa.data.WebDavSyncSecrets
import com.liaofl.twofa.data.WebDavSyncRepository
import com.liaofl.twofa.data.WebDavSyncState
import com.liaofl.twofa.scan.TotpQrScanScreen
import com.liaofl.twofa.security.VaultSession
import com.liaofl.twofa.security.AppUnlockRequest
import java.io.IOException
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.EnumMap
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val IDLE_TIMEOUT_MS = 5 * 60 * 1_000L

// 系统相册可能触发锁定，只暂存目标 id 和所选图片 URI，不保存二维码原文。
private data class GalleryScanRequest(val loginId: String?, val uri: Uri? = null)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setContent {
            TwoFaApp()
        }
    }
}

@Composable
private fun TwoFaApp() {
    val context = LocalContext.current
    val activity = remember(context) { context.findActivity() }
    val lifecycleOwner = LocalLifecycleOwner.current
    val database = remember { TwoFaDatabase.getInstance(context) }
    val secretCipher = remember { SecretCipher() }
    val webDavSyncDao = remember(database) { database.webDavSyncDao() }
    val repository = remember(database, secretCipher) {
        TotpAccountRepository(
            dao = database.totpAccountDao(),
            secretCipher = secretCipher,
            syncDao = webDavSyncDao,
            database = database,
        )
    }
    val vaultRepository = remember(database, secretCipher) {
        VaultRepository(
            dao = database.vaultDao(),
            secretCipher = secretCipher,
            syncDao = webDavSyncDao,
            database = database,
        )
    }
    val webDavSyncRepository = remember(database, repository, vaultRepository, secretCipher) {
        WebDavSyncRepository(
            dao = webDavSyncDao,
            totpRepository = repository,
            vaultRepository = vaultRepository,
            secretCipher = secretCipher,
            database = database,
        )
    }
    val uiScope = rememberCoroutineScope()
    val session = remember(uiScope) { VaultSession(uiScope.coroutineContext) }
    var localReadError by remember { mutableStateOf(false) }
    var showLocalReadError by remember { mutableStateOf(false) }
    var localReadRetry by remember { mutableIntStateOf(0) }
    val authenticationSignals = remember { mutableSetOf<CancellationSignal>() }
    val appUnlockRequest = remember { AppUnlockRequest() }
    var appUnlockSignal by remember { mutableStateOf<CancellationSignal?>(null) }
    var unlockResultReady by remember { mutableStateOf(false) }
    var pendingImportUri by remember { mutableStateOf<android.net.Uri?>(null) }
    var pendingExportUri by remember { mutableStateOf<android.net.Uri?>(null) }
    val snackbarHostState = remember { SnackbarHostState() }
    var localImportConflict by remember { mutableStateOf<LocalBackupConflictException?>(null) }
    var isLocalImportRunning by remember { mutableStateOf(false) }
    var accounts by remember { mutableStateOf(emptyList<TotpAccount>()) }
    var deletedAccounts by remember { mutableStateOf(emptyList<TotpAccount>()) }
    var vaultGroups by remember { mutableStateOf(emptyList<VaultGroup>()) }
    var vaultUrls by remember { mutableStateOf(emptyList<VaultGroupUrl>()) }
    var allVaultUrls by remember { mutableStateOf(emptyList<VaultGroupUrl>()) }
    var vaultLogins by remember { mutableStateOf(emptyList<VaultLogin>()) }
    var allVaultLogins by remember { mutableStateOf(emptyList<VaultLogin>()) }
    var deletedVaultGroups by remember { mutableStateOf(emptyList<VaultGroup>()) }
    var deletedVaultLogins by remember { mutableStateOf(emptyList<VaultLogin>()) }
    var webDavOutboxItems by remember { mutableStateOf(emptyList<SyncOutboxItem>()) }
    var webDavConfig by remember { mutableStateOf<WebDavSyncConfig?>(null) }
    var webDavSyncState by remember {
        mutableStateOf(
            WebDavSyncState(
                lastSuccessAtEpochSeconds = null,
                lastError = null,
                lastEndpointUrl = null,
                pendingCount = 0,
                expiredCount = 0,
            ),
        )
    }
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var vaultSearchQuery by rememberSaveable { mutableStateOf("") }
    var vaultLoginSearchQuery by rememberSaveable { mutableStateOf("") }
    var showAddDialog by rememberSaveable { mutableStateOf(false) }
    var showAddVaultGroupDialog by rememberSaveable { mutableStateOf(false) }
    var showVaultUrlDialog by remember { mutableStateOf(false) }
    var editingUrl by remember { mutableStateOf<VaultGroupUrl?>(null) }
    var deletingUrl by remember { mutableStateOf<VaultGroupUrl?>(null) }
    var showAddVaultLoginDialog by rememberSaveable { mutableStateOf(false) }
    var showScanner by remember { mutableStateOf(false) }
    var galleryRequest by remember { mutableStateOf<GalleryScanRequest?>(null) }
    var selectedVaultGroupId by rememberSaveable { mutableStateOf<String?>(null) }
    var otpScanTargetLoginId by remember { mutableStateOf<String?>(null) }
    var editingAccount by remember { mutableStateOf<TotpAccount?>(null) }
    var deletingAccount by remember { mutableStateOf<TotpAccount?>(null) }
    var permanentlyDeletingAccount by remember { mutableStateOf<TotpAccount?>(null) }
    var qrAccount by remember { mutableStateOf<TotpAccount?>(null) }
    var linkingOtpAccount by remember { mutableStateOf<TotpAccount?>(null) }
    var viewingVaultLogin by remember { mutableStateOf<VaultLogin?>(null) }
    var editingVaultLogin by remember { mutableStateOf<VaultLogin?>(null) }
    var deletingVaultLogin by remember { mutableStateOf<VaultLogin?>(null) }
    var permanentlyDeletingVaultLogin by remember { mutableStateOf<VaultLogin?>(null) }
    var deletingVaultGroup by remember { mutableStateOf<VaultGroup?>(null) }
    var permanentlyDeletingVaultGroup by remember { mutableStateOf<VaultGroup?>(null) }
    var pendingDuplicateVaultLoginAdd by remember { mutableStateOf<PendingVaultLoginAdd?>(null) }
    var showWebDavConfigDialog by rememberSaveable { mutableStateOf(false) }
    var webDavConfigSecrets by remember { mutableStateOf<WebDavSyncSecrets?>(null) }
    var showWebDavFailureDetails by rememberSaveable { mutableStateOf(false) }
    var pendingWebDavPullPreview by remember { mutableStateOf<WebDavPullPreview?>(null) }
    var showPlaintextWebDavBackupConfirm by rememberSaveable { mutableStateOf(false) }
    var showPlaintextWebDavRestoreFolders by remember { mutableStateOf(false) }
    var plaintextWebDavRestoreFolders by remember { mutableStateOf(emptyList<WebDavPlaintextBackupFolder>()) }
    var pendingPlaintextWebDavRestoreFolder by remember { mutableStateOf<WebDavPlaintextBackupFolder?>(null) }
    var isWebDavSyncRunning by remember { mutableStateOf(false) }
    var isAutoWebDavSyncRunning by remember { mutableStateOf(false) }
    var backupAction by remember { mutableStateOf<BackupAction?>(null) }
    var backupPreviewError by remember { mutableStateOf<String?>(null) }
    var pendingImportText by remember { mutableStateOf<String?>(null) }
    var pendingLocalBackupImport by remember { mutableStateOf<PendingLocalBackupImport?>(null) }
    var pendingDuplicateImport by remember { mutableStateOf<PendingDuplicateImport?>(null) }
    var isUnlocked by remember { mutableStateOf(false) }
    var isUnlockPromptVisible by remember { mutableStateOf(false) }
    var isDeviceSecure by remember { mutableStateOf(context.isDeviceSecure()) }
    var isQrAuthPromptVisible by remember { mutableStateOf(false) }
    var isForeground by remember {
        mutableStateOf(lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED))
    }
    var unlockMessage by rememberSaveable { mutableStateOf<String?>(null) }
    var unlockPromptRequest by rememberSaveable { mutableLongStateOf(0L) }
    var selectedTab by rememberSaveable { mutableStateOf(HomeTab.Codes) }
    var settingsPage by rememberSaveable { mutableStateOf(SettingsPage.Main) }
    var nowSeconds by remember { mutableLongStateOf(currentEpochSeconds()) }
    var lastInteractionAtMillis by remember { mutableLongStateOf(SystemClock.elapsedRealtime()) }
    val scope = remember(isUnlocked, session.generation) {
        val generation = session.generation
        CoroutineScope(session.scope.coroutineContext + CoroutineExceptionHandler { _, error ->
            if (error !is CancellationException && session.isCurrent(generation)) uiScope.launch {
                snackbarHostState.showLatestSnackbar("操作失败，未完成保存，请重试。")
            }
        })
    }

    // 锁定是会话边界：同步取消旧任务，并销毁所有包含明文或 secret 的界面状态。
    fun lockSession(preserveUnlockAuthentication: Boolean = false) {
        if (isUnlocked && galleryRequest?.uri != null) galleryRequest = null
        session.lock()
        authenticationSignals.toList().forEach { it.cancel() }
        authenticationSignals.clear()
        isUnlocked = false
        if (!preserveUnlockAuthentication) {
            appUnlockRequest.cancel()
            appUnlockSignal?.cancel()
            appUnlockSignal = null
            unlockResultReady = false
            isUnlockPromptVisible = false
        }
        isQrAuthPromptVisible = false
        accounts = emptyList()
        deletedAccounts = emptyList()
        allVaultLogins = emptyList()
        vaultLogins = emptyList()
        deletedVaultLogins = emptyList()
        vaultGroups = emptyList()
        deletedVaultGroups = emptyList()
        vaultUrls = emptyList()
        allVaultUrls = emptyList()
        webDavOutboxItems = emptyList()
        webDavConfig = null
        editingAccount = null
        deletingAccount = null
        permanentlyDeletingAccount = null
        qrAccount = null
        linkingOtpAccount = null
        viewingVaultLogin = null
        editingVaultLogin = null
        deletingVaultLogin = null
        permanentlyDeletingVaultLogin = null
        deletingVaultGroup = null
        permanentlyDeletingVaultGroup = null
        pendingDuplicateVaultLoginAdd = null
        webDavConfigSecrets = null
        pendingWebDavPullPreview = null
        pendingPlaintextWebDavRestoreFolder = null
        plaintextWebDavRestoreFolders = emptyList()
        pendingImportText = null
        backupPreviewError = null
        pendingLocalBackupImport = null
        pendingDuplicateImport = null
        localImportConflict = null
        backupAction = null
        showAddDialog = false
        showAddVaultGroupDialog = false
        showVaultUrlDialog = false
        editingUrl = null
        deletingUrl = null
        showAddVaultLoginDialog = false
        showScanner = false
        otpScanTargetLoginId = null
        showWebDavConfigDialog = false
        showWebDavFailureDetails = false
        showPlaintextWebDavBackupConfirm = false
        showPlaintextWebDavRestoreFolders = false
        isWebDavSyncRunning = false
        isAutoWebDavSyncRunning = false
        isLocalImportRunning = false
    }

    fun authenticateForSessionAction(
        title: String,
        subtitle: String,
        description: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
        onFailure: () -> Unit,
    ) {
        val generation = session.generation
        val signal = activity?.authenticateForSensitiveAction(
            title, subtitle, description,
            onSuccess = {
                if (session.isCurrent(generation) && isUnlocked && isForeground) onSuccess()
            },
            onError = { message ->
                if (session.isCurrent(generation) && isUnlocked && isForeground) onError(message)
            },
            onFailure = {
                if (session.isCurrent(generation) && isUnlocked && isForeground) onFailure()
            },
        )
        if (signal != null) authenticationSignals.add(signal)
    }

    val appVersion = remember(context) { context.appVersionName() }
    val vaultLoginsByOtpId = allVaultLogins
        .flatMap { login -> login.linkedOtpAccountIds.map { otpId -> otpId to login } }
        .groupBy(
            keySelector = { entry -> entry.first },
            valueTransform = { entry -> entry.second },
        )
    val visibleAccounts = accounts.filter { account ->
        val query = searchQuery.trim()
        val linkedLogins = vaultLoginsByOtpId[account.id].orEmpty()
        query.isEmpty() ||
            account.issuer.contains(query, ignoreCase = true) ||
            account.accountName.contains(query, ignoreCase = true) ||
            linkedLogins.any { login ->
                login.title.contains(query, ignoreCase = true) ||
                    login.username.contains(query, ignoreCase = true) ||
                    login.notes.contains(query, ignoreCase = true)
            }
    }
    val selectedVaultGroup = vaultGroups.firstOrNull { group -> group.id == selectedVaultGroupId }
    val vaultLoginsByGroupId = allVaultLogins.groupBy { login -> login.groupId }
    val vaultUrlsByGroupId = allVaultUrls.groupBy { url -> url.groupId }
    val visibleVaultGroups = vaultGroups.filter { group ->
        val query = vaultSearchQuery.trim()
        query.isEmpty() ||
            group.name.contains(query, ignoreCase = true) ||
            vaultUrlsByGroupId[group.id].orEmpty().any { url ->
                url.label.contains(query, ignoreCase = true) || url.url.contains(query, ignoreCase = true)
            } ||
            vaultLoginsByGroupId[group.id].orEmpty().any { login -> login.matchesVaultLoginQuery(query) }
    }
    val visibleVaultLogins = vaultLogins.filter { login ->
        val query = vaultLoginSearchQuery.trim()
        query.isEmpty() || login.matchesVaultLoginQuery(query)
    }
    val otpAccountsById = accounts.associateBy { account -> account.id }

    BackHandler(enabled = selectedTab == HomeTab.Settings && settingsPage == SettingsPage.Trash) {
        settingsPage = SettingsPage.Main
    }
    BackHandler(enabled = selectedTab == HomeTab.Accounts && selectedVaultGroupId != null) {
        selectedVaultGroupId = null
        vaultLoginSearchQuery = ""
        vaultUrls = emptyList()
        vaultLogins = emptyList()
    }

    // 注册在锁屏页之外，选择器遮住 Activity 后仍可接收返回值。重新解锁前不读取图片。
    val galleryLauncher = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        galleryRequest = if (uri != null) galleryRequest?.copy(uri = uri) else null
    }
    LaunchedEffect(isUnlocked, isForeground, galleryRequest) {
        val pending = galleryRequest
        if (isUnlocked && isForeground && pending?.uri != null) {
            otpScanTargetLoginId = pending.loginId
            showScanner = true
        }
    }

    val exportBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri -> pendingExportUri = uri }
    val importBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri -> pendingImportUri = uri }

    LaunchedEffect(isUnlocked, pendingExportUri) {
        if (isUnlocked && pendingExportUri != null) backupAction = BackupAction.Export
    }
    LaunchedEffect(isUnlocked, pendingImportUri) {
        val uri = pendingImportUri
        if (!isUnlocked || uri == null) return@LaunchedEffect
        session.run {
            val generation = session.generation
            try {
                val backupText = context.readText(uri)
                coroutineContext.ensureActive()
                if (!session.isCurrent(generation)) return@run
                when (repository.detectBackupFormat(backupText)) {
                    BackupImportFormat.EncryptedJson, BackupImportFormat.FullEncryptedJson -> {
                        pendingImportText = backupText
                        backupAction = BackupAction.ImportEncrypted
                    }
                    else -> {
                        val preview = webDavSyncRepository.previewLocalDetectedBackup(backupText)
                        coroutineContext.ensureActive()
                        if (!session.isCurrent(generation)) return@run
                        pendingLocalBackupImport = PendingLocalBackupImport(backupText, null, preview)
                    }
                }
                pendingImportUri = null
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                pendingImportUri = null
                snackbarHostState.showLatestSnackbar(error.message ?: "读取备份文件失败。")
            }
        }
    }

    DisposableEffect(lifecycleOwner, isUnlocked, isUnlockPromptVisible) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> {
                    isForeground = true
                    isDeviceSecure = context.isDeviceSecure()
                    // 只暂停未停止时也要检查是否已超时，不能靠回到前台续期。
                    if (isUnlocked && SystemClock.elapsedRealtime() - lastInteractionAtMillis >= IDLE_TIMEOUT_MS) lockSession()
                    SensitiveClipboard.clearExpired(context)
                }

                Lifecycle.Event.ON_STOP -> {
                    isForeground = false
                    // 系统 PIN/密码页可能触发 ON_STOP；只保留明确发起的 App 解锁请求。
                    lockSession(preserveUnlockAuthentication = isUnlockPromptVisible)
                }

                else -> Unit
            }
        }

        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    DisposableEffect(session) {
        onDispose {
            session.lock()
            appUnlockRequest.cancel()
            appUnlockSignal?.cancel()
            authenticationSignals.toList().forEach { it.cancel() }
            authenticationSignals.clear()
        }
    }

    LaunchedEffect(repository, isUnlocked, localReadRetry) {
        session.run {
            if (!isUnlocked) {
                accounts = emptyList()
                return@run
            }

            repository.observeAccounts().catch { error ->
                if (error is CancellationException) throw error
                localReadError = true
                showLocalReadError = true
            }.collect { storedAccounts ->
                accounts = storedAccounts
            }
        }
    }

    LaunchedEffect(repository, isUnlocked, localReadRetry) {
        session.run {
            if (isUnlocked) {
                try {
                    repository.purgeExpiredDeletedAccounts()
                } catch (error: Exception) {
                    if (error is CancellationException) throw error
                    localReadError = true
                    showLocalReadError = true
                }
            }
        }
    }

    LaunchedEffect(vaultRepository, isUnlocked, localReadRetry) {
        session.run {
            if (isUnlocked) {
                try {
                    vaultRepository.purgeExpiredDeletedLogins()
                } catch (error: Exception) {
                    if (error is CancellationException) throw error
                    localReadError = true
                    showLocalReadError = true
                }
            }
        }
    }

    LaunchedEffect(repository, isUnlocked, localReadRetry) {
        session.run {
            if (!isUnlocked) {
                deletedAccounts = emptyList()
                return@run
            }

            repository.observeDeletedAccounts().catch { error ->
                if (error is CancellationException) throw error
                localReadError = true
                showLocalReadError = true
            }.collect { storedAccounts ->
                deletedAccounts = storedAccounts
            }
        }
    }

    LaunchedEffect(vaultRepository, isUnlocked, localReadRetry) {
        session.run {
            if (!isUnlocked) {
                vaultGroups = emptyList()
                return@run
            }

            vaultRepository.observeGroups().catch { error ->
                if (error is CancellationException) throw error
                localReadError = true
                showLocalReadError = true
            }.collect { storedGroups ->
                vaultGroups = storedGroups
                if (selectedVaultGroupId != null && storedGroups.none { group -> group.id == selectedVaultGroupId }) {
                    selectedVaultGroupId = null
                }
            }
        }
    }

    LaunchedEffect(vaultRepository, isUnlocked, localReadRetry) {
        session.run {
            if (!isUnlocked) {
                allVaultLogins = emptyList()
                return@run
            }

            vaultRepository.observeAllLogins().catch { error ->
                if (error is CancellationException) throw error
                localReadError = true
                showLocalReadError = true
            }.collect { storedLogins ->
                allVaultLogins = storedLogins
            }
        }
    }

    LaunchedEffect(vaultRepository, isUnlocked, localReadRetry) {
        session.run {
            if (!isUnlocked) {
                allVaultUrls = emptyList()
                return@run
            }

            vaultRepository.observeAllUrls().catch { error ->
                if (error is CancellationException) throw error
                localReadError = true
                showLocalReadError = true
            }.collect { storedUrls ->
                allVaultUrls = storedUrls
            }
        }
    }

    LaunchedEffect(vaultRepository, isUnlocked, localReadRetry) {
        session.run {
            if (!isUnlocked) {
                deletedVaultGroups = emptyList()
                return@run
            }

            vaultRepository.observeDeletedGroups().catch { error ->
                if (error is CancellationException) throw error
                localReadError = true
                showLocalReadError = true
            }.collect { storedGroups ->
                deletedVaultGroups = storedGroups
            }
        }
    }

    LaunchedEffect(vaultRepository, isUnlocked, localReadRetry) {
        session.run {
            if (!isUnlocked) {
                deletedVaultLogins = emptyList()
                return@run
            }

            vaultRepository.observeDeletedLogins().catch { error ->
                if (error is CancellationException) throw error
                localReadError = true
                showLocalReadError = true
            }.collect { storedLogins ->
                deletedVaultLogins = storedLogins
            }
        }
    }

    LaunchedEffect(vaultRepository, isUnlocked, localReadRetry, selectedVaultGroupId) {
        session.run {
            val groupId = selectedVaultGroupId
            if (!isUnlocked || groupId == null) {
                vaultUrls = emptyList()
                return@run
            }

            vaultRepository.observeUrls(groupId).catch { error ->
                if (error is CancellationException) throw error
                localReadError = true
                showLocalReadError = true
            }.collect { storedUrls ->
                vaultUrls = storedUrls
            }
        }
    }

    LaunchedEffect(vaultRepository, isUnlocked, localReadRetry, selectedVaultGroupId) {
        session.run {
            val groupId = selectedVaultGroupId
            if (!isUnlocked || groupId == null) {
                vaultLogins = emptyList()
                return@run
            }

            vaultRepository.observeLogins(groupId).catch { error ->
                if (error is CancellationException) throw error
                localReadError = true
                showLocalReadError = true
            }.collect { storedLogins ->
                vaultLogins = storedLogins
            }
        }
    }

    LaunchedEffect(webDavSyncRepository, isUnlocked, localReadRetry) {
        session.run {
            if (!isUnlocked) {
                webDavConfig = null
                return@run
            }

            webDavSyncRepository.observeConfig().catch { error ->
                if (error is CancellationException) throw error
                localReadError = true
                showLocalReadError = true
            }.collect { config ->
                webDavConfig = config
            }
        }
    }

    LaunchedEffect(webDavSyncRepository, isUnlocked, localReadRetry) {
        session.run {
            if (!isUnlocked) {
                return@run
            }

            webDavSyncRepository.observeStatus().catch { error ->
                if (error is CancellationException) throw error
                localReadError = true
                showLocalReadError = true
            }.collect { status ->
                webDavSyncState = status
            }
        }
    }

    LaunchedEffect(webDavSyncRepository, isUnlocked, localReadRetry) {
        session.run {
            if (!isUnlocked) {
                webDavOutboxItems = emptyList()
                return@run
            }

            webDavSyncRepository.observeOutboxItems().catch { error ->
                if (error is CancellationException) throw error
                localReadError = true
                showLocalReadError = true
            }.collect { items ->
                webDavOutboxItems = items
            }
        }
    }

    LaunchedEffect(
        isUnlocked,
        webDavConfig?.updatedAtEpochSeconds,
        webDavSyncState.pendingCount,
        localReadError,
        pendingWebDavPullPreview,
        isWebDavSyncRunning,
    ) {
        session.run {
            val generation = session.generation
            val config = webDavConfig
            if (
                !isUnlocked ||
                localReadError ||
                pendingWebDavPullPreview != null ||
                isWebDavSyncRunning ||
                config?.enabled != true ||
                webDavSyncState.pendingCount <= 0 ||
                isAutoWebDavSyncRunning
            ) {
                return@run
            }

            delay(5_000)
            isAutoWebDavSyncRunning = true
            try {
                // 下载及冲突确认期间暂停上传，保留远端快照供用户选择。
                while (isUnlocked && webDavConfig?.enabled == true &&
                    pendingWebDavPullPreview == null && !isWebDavSyncRunning) {
                    val hasMorePending = try {
                        webDavSyncRepository.syncPendingIfPossible(appVersion = appVersion)
                    } catch (_: IllegalArgumentException) {
                        delay(15 * 60 * 1_000L)
                        true
                    } catch (_: IOException) {
                        delay(15 * 60 * 1_000L)
                        true
                    } catch (error: Exception) {
                        if (error is CancellationException) throw error
                        snackbarHostState.showLatestSnackbar("无法读取同步数据或凭据，请重试或重新配置 WebDAV。")
                        break
                    }
                    if (!hasMorePending) {
                        break
                    }
                    delay(5_000)
                }
            } finally {
                if (session.isCurrent(generation)) isAutoWebDavSyncRunning = false
            }
        }
    }

    LaunchedEffect(selectedTab) {
        if (selectedTab != HomeTab.Settings) {
            settingsPage = SettingsPage.Main
        }
    }

    LaunchedEffect(isUnlocked, isDeviceSecure, isForeground, unlockPromptRequest, activity) {
        if (isUnlocked || !isDeviceSecure || !isForeground || activity == null || isUnlockPromptVisible) {
            return@LaunchedEffect
        }

        isUnlockPromptVisible = true
        unlockMessage = null
        val request = appUnlockRequest.begin()
        appUnlockSignal = activity.authenticateForAppUnlock(
            onSuccess = {
                if (!appUnlockRequest.isCurrent(request)) return@authenticateForAppUnlock
                appUnlockRequest.accept(request)
                unlockResultReady = true
            },
            onError = { message ->
                if (!appUnlockRequest.isCurrent(request)) return@authenticateForAppUnlock
                appUnlockRequest.cancel()
                unlockMessage = message
                isUnlockPromptVisible = false
                unlockResultReady = false
                appUnlockSignal = null
            },
            onFailure = {
                if (!appUnlockRequest.isCurrent(request)) return@authenticateForAppUnlock
                unlockMessage = "未识别，请重试。"
            },
        )
    }

    LaunchedEffect(isForeground, unlockResultReady) {
        if (unlockResultReady && appUnlockRequest.consumeInForeground(isForeground)) {
            session.unlock()
            isUnlocked = true
            lastInteractionAtMillis = SystemClock.elapsedRealtime()
            isUnlockPromptVisible = false
            unlockMessage = null
            unlockResultReady = false
            appUnlockSignal = null
        }
    }

    LaunchedEffect(Unit) {
        while (true) {
            nowSeconds = currentEpochSeconds()
            if (isUnlockPromptVisible && !appUnlockRequest.isPending) {
                lockSession()
            }
            if (isUnlocked && SystemClock.elapsedRealtime() - lastInteractionAtMillis >= IDLE_TIMEOUT_MS) {
                lockSession()
            }
            delay(1_000)
        }
    }

    MaterialTheme(
        colorScheme = lightColorScheme(
            primary = AppBlue,
            secondary = AppGreen,
            background = AppBackground,
            surface = AppBackground,
            surfaceVariant = Color(0xFFEFF3F8),
            outlineVariant = Color(0xFFDDE3EC),
        ),
    ) {
        Surface(
            modifier = Modifier
                .fillMaxSize()
                .pointerInput(Unit) {
                    awaitPointerEventScope {
                        while (true) {
                            val event = awaitPointerEvent(androidx.compose.ui.input.pointer.PointerEventPass.Initial)
                            val now = SystemClock.elapsedRealtime()
                            if (isUnlocked && now - lastInteractionAtMillis >= IDLE_TIMEOUT_MS) {
                                event.changes.forEach { it.consume() }
                                lockSession()
                            } else {
                                lastInteractionAtMillis = now
                            }
                        }
                    }
                },
        ) {
            if (!isUnlocked) {
                AppLockScreen(
                    isDeviceSecure = isDeviceSecure,
                    isUnlockPromptVisible = isUnlockPromptVisible,
                    message = unlockMessage,
                    onUnlock = { unlockPromptRequest += 1 },
                    onOpenSecuritySettings = {
                        context.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS))
                    },
                )
                return@Surface
            }

            if (showLocalReadError) {
                AlertDialog(
                    onDismissRequest = { showLocalReadError = false },
                    title = { Text("读取本地数据失败") },
                    text = { Text("原始数据已保留。请重试；仍失败时可从备份恢复。") },
                    confirmButton = {
                        TextButton(onClick = {
                            showLocalReadError = false
                            localReadError = false
                            localReadRetry += 1
                        }) { Text("重试") }
                    },
                    dismissButton = {
                        TextButton(onClick = {
                            showLocalReadError = false
                            selectedTab = HomeTab.Settings
                            settingsPage = SettingsPage.Main
                            importBackupLauncher.launch(arrayOf("*/*"))
                        }) { Text("从备份恢复") }
                    },
                )
            }

            if (showScanner) {
                val scanningImage = galleryRequest?.uri
                TotpQrScanScreen(
                    galleryUri = scanningImage,
                    onPickImage = {
                        galleryRequest = GalleryScanRequest(otpScanTargetLoginId)
                        galleryLauncher.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
                    },
                    onGalleryFinished = { galleryRequest = null },
                    onOtpAuthUriScanned = scanned@{ uri ->
                        // 相册打开时丢弃尚未完成的相机帧，避免两个识别结果重复入库。
                        if (!showScanner || !isUnlocked || !isForeground ||
                            (galleryRequest != null && scanningImage == null) || galleryRequest?.uri != scanningImage
                        ) return@scanned
                        val targetLoginId = otpScanTargetLoginId
                        showScanner = false
                        otpScanTargetLoginId = null
                        galleryRequest = null
                        scope.launch {
                            try {
                                val importedAccounts = parseOtpImportViaRust(uri)
                                val importedCount = if (targetLoginId == null) {
                                    repository.importAccounts(importedAccounts)
                                } else {
                                    require(importedAccounts.size == 1) { "一个账号只能关联 1 个验证码，请扫描单个 otpauth:// 二维码。" }
                                    database.withTransaction {
                                        val otpId = importOrFindOtpIds(repository, importedAccounts).first()
                                        vaultRepository.linkOtp(
                                            loginId = targetLoginId,
                                            totpAccountId = otpId,
                                        )
                                    }
                                    1
                                }
                                snackbarHostState.showLatestSnackbar(
                                    if (targetLoginId == null) {
                                        "已添加 $importedCount 个扫码账号。"
                                    } else {
                                        "已关联 $importedCount 个 2FA。"
                                    },
                                )
                            } catch (duplicate: DuplicateOtpSecretException) {
                                pendingDuplicateImport = duplicate.toPendingImport()
                            } catch (error: OtpAuthUriParseException) {
                                snackbarHostState.showLatestSnackbar(error.toUserMessage())
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "扫码内容不合法。")
                            }
                        }
                    },
                    onClose = {
                        galleryRequest = null
                        showScanner = false
                        otpScanTargetLoginId = null
                    },
                )
                return@Surface
            }

            Scaffold(
                snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
                containerColor = AppBackground,
                bottomBar = {
                    HomeBottomBar(
                        selectedTab = selectedTab,
                        onTabSelected = { selectedTab = it },
                    )
                },
                floatingActionButton = {
                    if (selectedTab == HomeTab.Accounts) {
                        FloatingActionButton(
                            onClick = {
                                if (selectedVaultGroup == null) {
                                    showAddVaultGroupDialog = true
                                } else {
                                    showAddVaultLoginDialog = true
                                }
                            },
                            containerColor = AppBlue,
                            contentColor = Color.White,
                            elevation = FloatingActionButtonDefaults.elevation(defaultElevation = 8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Add,
                                contentDescription = if (selectedVaultGroup == null) "添加分组" else "添加账号密码",
                            )
                        }
                    } else if (selectedTab == HomeTab.Codes) {
                        FloatingActionButton(
                            onClick = { showAddDialog = true },
                            containerColor = AppBlue,
                            contentColor = Color.White,
                            elevation = FloatingActionButtonDefaults.elevation(defaultElevation = 8.dp),
                        ) {
                            Icon(imageVector = Icons.Filled.Add, contentDescription = "添加账号")
                        }
                    }
                },
            ) { contentPadding ->
                when (selectedTab) {
                    HomeTab.Accounts -> {
                        if (selectedVaultGroup == null) {
                            VaultGroupsContent(
                                groups = visibleVaultGroups,
                                totalGroups = vaultGroups.size,
                                searchQuery = vaultSearchQuery,
                                onSearchQueryChange = { vaultSearchQuery = it },
                                onOpenGroup = { group ->
                                    selectedVaultGroupId = group.id
                                    val query = vaultSearchQuery.trim()
                                    vaultLoginSearchQuery = if (
                                        query.isNotEmpty() &&
                                        vaultLoginsByGroupId[group.id].orEmpty().any { login -> login.matchesVaultLoginQuery(query) }
                                    ) {
                                        query
                                    } else {
                                        ""
                                    }
                                },
                                onDeleteGroup = { group -> deletingVaultGroup = group },
                                modifier = Modifier.padding(contentPadding),
                            )
                        } else {
                            VaultGroupDetailContent(
                                group = selectedVaultGroup,
                                urls = vaultUrls,
                                logins = visibleVaultLogins,
                                totalLogins = vaultLogins.size,
                                searchQuery = vaultLoginSearchQuery,
                                onSearchQueryChange = { vaultLoginSearchQuery = it },
                                otpAccountsById = otpAccountsById,
                                nowSeconds = nowSeconds,
                                onBack = {
                                    selectedVaultGroupId = null
                                    vaultLoginSearchQuery = ""
                                },
                                onAddUrl = {
                                    editingUrl = null
                                    showVaultUrlDialog = true
                                },
                                onEditUrl = {
                                    editingUrl = it
                                    showVaultUrlDialog = true
                                },
                                onDeleteUrl = { deletingUrl = it },
                                onAddLogin = { showAddVaultLoginDialog = true },
                                onDeleteGroup = { group -> deletingVaultGroup = group },
                                onOpenUrl = { url ->
                                    try {
                                        openUrlInBrowserChooser(context, url.url)
                                    } catch (error: RuntimeException) {
                                        scope.launch { snackbarHostState.showLatestSnackbar("无法打开网站地址。") }
                                    }
                                },
                                onCopyPassword = { login ->
                                    copyPassword(context, login)
                                },
                                onScanOtp = { login ->
                                    otpScanTargetLoginId = login.id
                                    showScanner = true
                                },
                                onViewLogin = { login -> viewingVaultLogin = login },
                                onEditLogin = { login -> editingVaultLogin = login },
                                onDeleteLogin = { login -> deletingVaultLogin = login },
                                modifier = Modifier.padding(contentPadding),
                            )
                        }
                    }

                    HomeTab.Codes -> {
                        HomeContent(
                            accounts = visibleAccounts,
                            totalAccounts = accounts.size,
                            searchQuery = searchQuery,
                            onSearchQueryChange = { searchQuery = it },
                            nowSeconds = nowSeconds,
                            linkedVaultLoginsByOtpId = vaultLoginsByOtpId,
                            onScan = { showScanner = true },
                            onEdit = { account -> editingAccount = account },
                            onShowQr = { account ->
                                if (isQrAuthPromptVisible) {
                                    scope.launch { snackbarHostState.showLatestSnackbar("正在等待系统验证。") }
                                } else if (!isDeviceSecure) {
                                    scope.launch { snackbarHostState.showLatestSnackbar("请先设置系统锁屏后再显示二维码。") }
                                } else if (activity == null) {
                                    scope.launch { snackbarHostState.showLatestSnackbar("无法启动系统验证。") }
                                } else {
                                    isQrAuthPromptVisible = true
                                    authenticateForSessionAction(
                                        title = "显示二维码",
                                        subtitle = "验证身份后显示 ${account.issuer} 的二维码",
                                        description = "二维码包含账号 secret，请在可信环境中展示。",
                                        onSuccess = {
                                            qrAccount = account
                                            isQrAuthPromptVisible = false
                                        },
                                        onError = { message ->
                                            isQrAuthPromptVisible = false
                                            scope.launch {
                                                snackbarHostState.showLatestSnackbar(message.ifBlank { "显示二维码已取消。" })
                                            }
                                        },
                                        onFailure = {
                                            scope.launch { snackbarHostState.showLatestSnackbar("未识别，请重试。") }
                                        },
                                    )
                                }
                            },
                            onIncrementHotpCounter = { account ->
                                scope.launch {
                                    try {
                                        repository.incrementHotpCounter(account)
                                    } catch (error: IllegalArgumentException) {
                                        snackbarHostState.showLatestSnackbar(error.message ?: "HOTP 计数器更新失败。")
                                    }
                                }
                            },
                            onLinkToVaultLogin = { account -> linkingOtpAccount = account },
                            onUnlinkFromVaultLogin = { account ->
                                scope.launch {
                                    vaultRepository.unlinkOtp(account.id)
                                    snackbarHostState.showLatestSnackbar("已取消关联。")
                                }
                            },
                            onReorder = { reorderedAccounts ->
                                scope.launch {
                                    repository.updateOrder(reorderedAccounts)
                                }
                            },
                            onDelete = { account ->
                                deletingAccount = account
                            },
                            modifier = Modifier.padding(contentPadding),
                        )
                    }

                    HomeTab.Settings -> {
                        when (settingsPage) {
                            SettingsPage.Main -> {
                                SettingsContent(
                                    deletedCount = deletedAccounts.size + deletedVaultGroups.size + deletedVaultLogins.size,
                                    webDavConfig = webDavConfig,
                                    webDavSyncState = webDavSyncState,
                                    isWebDavSyncRunning = isWebDavSyncRunning,
                                    hasWebDavFailureDetails = webDavOutboxItems.isNotEmpty(),
                                    onExportBackup = {
                                        if (
                                            accounts.isEmpty() &&
                                            vaultGroups.isEmpty() &&
                                            allVaultLogins.isEmpty()
                                        ) {
                                            scope.launch { snackbarHostState.showLatestSnackbar("没有可备份的数据。") }
                                        } else {
                                            exportBackupLauncher.launch("twofa-backup-${LocalDate.now()}.json")
                                        }
                                    },
                                    onImportBackup = { importBackupLauncher.launch(arrayOf("application/json", "text/plain", "text/*", "*/*")) },
                                    onOpenWebDavConfig = {
                                        webDavConfigSecrets = null
                                        showWebDavConfigDialog = true
                                    },
                                    onTestWebDav = {
                                        scope.launch {
                                            isWebDavSyncRunning = true
                                            try {
                                                val endpoint = webDavSyncRepository.testConnection()
                                                snackbarHostState.showLatestSnackbar("WebDAV 连接成功：$endpoint")
                                            } catch (error: IllegalArgumentException) {
                                                snackbarHostState.showLatestSnackbar(error.message ?: "WebDAV 连接失败。")
                                            } catch (error: IOException) {
                                                snackbarHostState.showLatestSnackbar(error.message ?: "WebDAV 连接失败。")
                                            } finally {
                                                if (scope.coroutineContext.isActive) isWebDavSyncRunning = false
                                            }
                                        }
                                    },
                                    onPushWebDav = {
                                        scope.launch {
                                            isWebDavSyncRunning = true
                                            try {
                                                val endpoint = webDavSyncRepository.pushNow(appVersion = appVersion)
                                                snackbarHostState.showLatestSnackbar("已同步到 WebDAV：$endpoint")
                                            } catch (error: IllegalArgumentException) {
                                                snackbarHostState.showLatestSnackbar(error.message ?: "同步到 WebDAV 失败。")
                                            } catch (error: IOException) {
                                                snackbarHostState.showLatestSnackbar(error.message ?: "同步到 WebDAV 失败。")
                                            } finally {
                                                if (scope.coroutineContext.isActive) isWebDavSyncRunning = false
                                            }
                                        }
                                    },
                                    onPullWebDav = {
                                        scope.launch {
                                            isWebDavSyncRunning = true
                                            try {
                                                val preview = webDavSyncRepository.preparePullPreview()
                                                coroutineContext.ensureActive()
                                                if (preview.conflicts.isEmpty()) {
                                                    val importedCount = webDavSyncRepository.applyPullPreview(
                                                        preview = preview,
                                                        choices = emptyMap(),
                                                    )
                                                    snackbarHostState.showLatestSnackbar("已从 WebDAV 同步 $importedCount 条数据。")
                                                } else {
                                                    pendingWebDavPullPreview = preview
                                                    snackbarHostState.showLatestSnackbar("发现 ${preview.conflicts.size} 条冲突，请逐条确认。")
                                                }
                                            } catch (error: IllegalArgumentException) {
                                                snackbarHostState.showLatestSnackbar(error.message ?: "从 WebDAV 同步失败。")
                                            } catch (error: IOException) {
                                                snackbarHostState.showLatestSnackbar(error.message ?: "从 WebDAV 同步失败。")
                                            } finally {
                                                if (scope.coroutineContext.isActive) isWebDavSyncRunning = false
                                            }
                                        }
                                    },
                                    onPlaintextWebDavBackup = {
                                        showPlaintextWebDavBackupConfirm = true
                                    },
                                    onPlaintextWebDavRestore = {
                                        scope.launch {
                                            isWebDavSyncRunning = true
                                            try {
                                                plaintextWebDavRestoreFolders = webDavSyncRepository.listPlaintextBackupFolders()
                                                if (plaintextWebDavRestoreFolders.isEmpty()) {
                                                    snackbarHostState.showLatestSnackbar("未找到 WebDAV 明文备份目录。")
                                                } else {
                                                    showPlaintextWebDavRestoreFolders = true
                                                }
                                            } catch (error: IllegalArgumentException) {
                                                snackbarHostState.showLatestSnackbar(error.message ?: "加载明文备份目录失败。")
                                            } catch (error: IOException) {
                                                snackbarHostState.showLatestSnackbar(error.message ?: "加载明文备份目录失败。")
                                            } finally {
                                                if (scope.coroutineContext.isActive) isWebDavSyncRunning = false
                                            }
                                        }
                                    },
                                    onOpenWebDavFailureDetails = {
                                        showWebDavFailureDetails = true
                                    },
                                    onOpenTrash = { settingsPage = SettingsPage.Trash },
                                    modifier = Modifier.padding(contentPadding),
                                )
                            }

                            SettingsPage.Trash -> {
                                TrashContent(
                                    deletedAccounts = deletedAccounts,
                                    deletedVaultGroups = deletedVaultGroups,
                                    deletedVaultLogins = deletedVaultLogins,
                                    onBack = { settingsPage = SettingsPage.Main },
                                    onRestore = { account ->
                                        scope.launch {
                                            repository.restore(account)
                                            snackbarHostState.showLatestSnackbar("已恢复 ${account.issuer}。")
                                        }
                                    },
                                    onPermanentlyDelete = { account ->
                                        permanentlyDeletingAccount = account
                                    },
                                    onRestoreVaultLogin = { login ->
                                        scope.launch {
                                            vaultRepository.restoreLogin(login)
                                            snackbarHostState.showLatestSnackbar("已恢复 ${login.title}。")
                                        }
                                    },
                                    onPermanentlyDeleteVaultLogin = { login ->
                                        permanentlyDeletingVaultLogin = login
                                    },
                                    onRestoreVaultGroup = { group ->
                                        scope.launch {
                                            vaultRepository.restoreGroup(group)
                                            snackbarHostState.showLatestSnackbar("已恢复分组 ${group.name}。")
                                        }
                                    },
                                    onPermanentlyDeleteVaultGroup = { group ->
                                        permanentlyDeletingVaultGroup = group
                                    },
                                    modifier = Modifier.padding(contentPadding),
                                )
                            }
                        }
                    }
                }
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
                                val importedCount = repository.importAccounts(account)
                                showAddDialog = false
                                snackbarHostState.showLatestSnackbar("已添加 $importedCount 个账号。")
                            } catch (duplicate: DuplicateOtpSecretException) {
                                showAddDialog = false
                                pendingDuplicateImport = duplicate.toPendingImport()
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "添加失败。")
                            }
                        }
                    },
                )
            }

            if (showAddVaultGroupDialog) {
                AddVaultGroupDialog(
                    onDismiss = { showAddVaultGroupDialog = false },
                    onAdd = { name, url ->
                        scope.launch {
                            try {
                                val groupId = vaultRepository.addGroup(name = name, firstUrl = url)
                                selectedVaultGroupId = groupId
                                showAddVaultGroupDialog = false
                                snackbarHostState.showLatestSnackbar("已创建分组。")
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "创建分组失败。")
                            }
                        }
                    },
                )
            }

            if (showVaultUrlDialog && selectedVaultGroup != null) {
                val original = editingUrl
                var saving by remember { mutableStateOf(false) }
                VaultUrlDialog(
                    group = selectedVaultGroup,
                    original = original,
                    saving = saving,
                    onDismiss = {
                        if (!saving) {
                            showVaultUrlDialog = false
                            editingUrl = null
                        }
                    },
                    onSave = { label, url ->
                        saving = true
                        scope.launch {
                            try {
                                vaultRepository.saveUrl(selectedVaultGroup.id, label, url, original)
                                showVaultUrlDialog = false
                                editingUrl = null
                                snackbarHostState.showLatestSnackbar(if (original == null) "已添加网站地址。" else "已更新网站地址。")
                            } catch (error: IllegalArgumentException) {
                                showVaultUrlDialog = false
                                editingUrl = null
                                snackbarHostState.showLatestSnackbar(error.message ?: "保存网站失败。")
                            } finally {
                                saving = false
                            }
                        }
                    },
                )
            }

            deletingUrl?.let { target ->
                AlertDialog(
                    onDismissRequest = { deletingUrl = null },
                    title = { Text("删除网站") },
                    text = {
                        Column(Modifier.verticalScroll(rememberScrollState())) {
                            Text("确认删除以下网站地址？不会删除分组或账号，此操作不能撤销。")
                            Text(target.url, modifier = Modifier.padding(top = 8.dp))
                        }
                    },
                    confirmButton = {
                        TextButton(onClick = {
                            deletingUrl = null
                            scope.launch {
                                try {
                                    vaultRepository.deleteUrl(target)
                                    snackbarHostState.showLatestSnackbar("已删除网站地址。")
                                } catch (error: IllegalArgumentException) {
                                    snackbarHostState.showLatestSnackbar(error.message ?: "删除网站失败。")
                                }
                            }
                        }) { Text("删除", color = MaterialTheme.colorScheme.error) }
                    },
                    dismissButton = {
                        TextButton(onClick = { deletingUrl = null }) { Text("取消") }
                    },
                )
            }

            if (showAddVaultLoginDialog && selectedVaultGroup != null) {
                AddVaultLoginDialog(
                    group = selectedVaultGroup,
                    otpAccounts = accounts.filter { account -> account.id !in vaultLoginsByOtpId },
                    onDismiss = { showAddVaultLoginDialog = false },
                    onAdd = { title, username, password, notes, otpAccountIds ->
                        scope.launch {
                            try {
                                val duplicateLogin = vaultLogins.findDuplicateVaultLogin(
                                    title = title,
                                    username = username,
                                )
                                if (duplicateLogin != null) {
                                    pendingDuplicateVaultLoginAdd = PendingVaultLoginAdd(
                                        groupId = selectedVaultGroup.id,
                                        title = title,
                                        username = username,
                                        password = password,
                                        notes = notes,
                                        linkedOtpAccountIds = otpAccountIds,
                                        duplicateLogin = duplicateLogin,
                                    )
                                } else {
                                    vaultRepository.addLogin(
                                        groupId = selectedVaultGroup.id,
                                        title = title,
                                        username = username,
                                        password = password,
                                        notes = notes,
                                        linkedOtpAccountIds = otpAccountIds,
                                    )
                                    showAddVaultLoginDialog = false
                                    snackbarHostState.showLatestSnackbar("已添加账号密码。")
                                }
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "添加账号失败。")
                            }
                        }
                    },
                )
            }

            pendingDuplicateVaultLoginAdd?.let { pending ->
                DuplicateVaultLoginDialog(
                    duplicateLogin = pending.duplicateLogin,
                    onDismiss = { pendingDuplicateVaultLoginAdd = null },
                    onAddAnyway = {
                        scope.launch {
                            try {
                                vaultRepository.addLogin(
                                    groupId = pending.groupId,
                                    title = pending.title,
                                    username = pending.username,
                                    password = pending.password,
                                    notes = pending.notes,
                                    linkedOtpAccountIds = pending.linkedOtpAccountIds,
                                )
                                pendingDuplicateVaultLoginAdd = null
                                showAddVaultLoginDialog = false
                                snackbarHostState.showLatestSnackbar("已新增同名账号。")
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "添加账号失败。")
                            }
                        }
                    },
                    onOverwrite = {
                        scope.launch {
                            try {
                                vaultRepository.updateLogin(
                                    login = pending.duplicateLogin,
                                    title = pending.title,
                                    username = pending.username,
                                    password = pending.password,
                                    notes = pending.notes,
                                    linkedOtpAccountIds = pending.linkedOtpAccountIds,
                                )
                                pendingDuplicateVaultLoginAdd = null
                                showAddVaultLoginDialog = false
                                snackbarHostState.showLatestSnackbar("已覆盖已有账号。")
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "覆盖账号失败。")
                            }
                        }
                    },
                )
            }

            viewingVaultLogin?.let { login ->
                ViewVaultLoginDialog(
                    login = login,
                    linkedAccounts = login.linkedOtpAccountIds.mapNotNull { id -> otpAccountsById[id] },
                    nowSeconds = nowSeconds,
                    onDismiss = { viewingVaultLogin = null },
                )
            }

            editingVaultLogin?.let { login ->
                EditVaultLoginDialog(
                    login = login,
                    otpAccounts = accounts.filter { account ->
                        val linkedLogin = vaultLoginsByOtpId[account.id]?.firstOrNull()
                        linkedLogin == null || linkedLogin.id == login.id
                    },
                    onDismiss = { editingVaultLogin = null },
                    onUpdate = { title, username, password, notes, otpAccountIds ->
                        scope.launch {
                            try {
                                vaultRepository.updateLogin(
                                    login = login,
                                    title = title,
                                    username = username,
                                    password = password,
                                    notes = notes,
                                    linkedOtpAccountIds = otpAccountIds,
                                )
                                editingVaultLogin = null
                                snackbarHostState.showLatestSnackbar("已更新账号密码。")
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "更新账号失败。")
                            }
                        }
                    },
                )
            }

            deletingVaultLogin?.let { login ->
                DeleteVaultLoginDialog(
                    login = login,
                    onDismiss = { deletingVaultLogin = null },
                    onConfirm = {
                        scope.launch {
                            vaultRepository.deleteLogin(login)
                            deletingVaultLogin = null
                            snackbarHostState.showLatestSnackbar("已移入回收站：${login.title}。")
                        }
                    },
                )
            }

            permanentlyDeletingVaultLogin?.let { login ->
                PermanentlyDeleteVaultLoginDialog(
                    login = login,
                    onDismiss = { permanentlyDeletingVaultLogin = null },
                    onConfirm = {
                        scope.launch {
                            vaultRepository.permanentlyDeleteLogin(login)
                            permanentlyDeletingVaultLogin = null
                            snackbarHostState.showLatestSnackbar("已彻底删除 ${login.title}。")
                        }
                    },
                )
            }

            permanentlyDeletingVaultGroup?.let { group ->
                PermanentlyDeleteVaultGroupDialog(
                    group = group,
                    onDismiss = { permanentlyDeletingVaultGroup = null },
                    onConfirm = {
                        if (group.totalLoginCount > 0) {
                            if (isQrAuthPromptVisible) {
                                scope.launch { snackbarHostState.showLatestSnackbar("正在等待系统验证。") }
                            } else if (!isDeviceSecure) {
                                scope.launch { snackbarHostState.showLatestSnackbar("请先设置系统锁屏后再彻底删除含账号的分组。") }
                            } else if (activity == null) {
                                scope.launch { snackbarHostState.showLatestSnackbar("无法启动系统验证。") }
                            } else {
                                isQrAuthPromptVisible = true
                                authenticateForSessionAction(
                                    title = "彻底删除账号分组",
                                    subtitle = "验证身份后彻底删除 ${group.name}",
                                    description = "该分组包含账号密码，彻底删除后不能恢复。",
                                    onSuccess = {
                                        isQrAuthPromptVisible = false
                                        scope.launch {
                                            vaultRepository.permanentlyDeleteGroup(group)
                                            permanentlyDeletingVaultGroup = null
                                            snackbarHostState.showLatestSnackbar("已彻底删除分组 ${group.name}。")
                                        }
                                    },
                                    onError = { message ->
                                        isQrAuthPromptVisible = false
                                        scope.launch {
                                            snackbarHostState.showLatestSnackbar(message.ifBlank { "彻底删除分组已取消。" })
                                        }
                                    },
                                    onFailure = {
                                        isQrAuthPromptVisible = false
                                        scope.launch { snackbarHostState.showLatestSnackbar("未识别，请重试。") }
                                    },
                                )
                            }
                        } else {
                            scope.launch {
                                vaultRepository.permanentlyDeleteGroup(group)
                                permanentlyDeletingVaultGroup = null
                                snackbarHostState.showLatestSnackbar("已彻底删除分组 ${group.name}。")
                            }
                        }
                    },
                )
            }

            deletingVaultGroup?.let { group ->
                DeleteVaultGroupDialog(
                    group = group,
                    onDismiss = { deletingVaultGroup = null },
                    onConfirm = {
                        if (group.totalLoginCount > 0) {
                            if (isQrAuthPromptVisible) {
                                scope.launch { snackbarHostState.showLatestSnackbar("正在等待系统验证。") }
                            } else if (!isDeviceSecure) {
                                scope.launch { snackbarHostState.showLatestSnackbar("请先设置系统锁屏后再删除含账号的分组。") }
                            } else if (activity == null) {
                                scope.launch { snackbarHostState.showLatestSnackbar("无法启动系统验证。") }
                            } else {
                                isQrAuthPromptVisible = true
                                authenticateForSessionAction(
                                    title = "删除账号分组",
                                    subtitle = "验证身份后将 ${group.name} 移入回收站",
                                    description = "该分组包含账号密码，移入回收站后会隐藏组内账号。",
                                    onSuccess = {
                                        isQrAuthPromptVisible = false
                                        scope.launch {
                                            vaultRepository.deleteGroup(group)
                                            if (selectedVaultGroupId == group.id) {
                                                selectedVaultGroupId = null
                                                vaultLoginSearchQuery = ""
                                            }
                                            deletingVaultGroup = null
                                            snackbarHostState.showLatestSnackbar("已将分组 ${group.name} 及组内账号移入回收站。")
                                        }
                                    },
                                    onError = { message ->
                                        isQrAuthPromptVisible = false
                                        scope.launch {
                                            snackbarHostState.showLatestSnackbar(message.ifBlank { "删除分组已取消。" })
                                        }
                                    },
                                    onFailure = {
                                        isQrAuthPromptVisible = false
                                        scope.launch { snackbarHostState.showLatestSnackbar("未识别，请重试。") }
                                    },
                                )
                            }
                        } else {
                            scope.launch {
                                vaultRepository.deleteGroup(group)
                                if (selectedVaultGroupId == group.id) {
                                    selectedVaultGroupId = null
                                    vaultLoginSearchQuery = ""
                                }
                                deletingVaultGroup = null
                                snackbarHostState.showLatestSnackbar("已将分组 ${group.name} 移入回收站。")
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
                                if (!updatedAccount.secret.contentEquals(account.secret)) {
                                    val duplicate = repository.findActiveAccountBySecret(updatedAccount.secret)
                                    require(duplicate == null || duplicate.id == account.id) { "其他账号已使用此密钥，请检查后重试。" }
                                }
                                repository.update(updatedAccount)
                                editingAccount = null
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "更新失败。")
                            }
                        }
                    },
                )
            }

            linkingOtpAccount?.let { account ->
                LinkOtpToVaultLoginDialog(
                    account = account,
                    logins = allVaultLogins.filter { login -> login.linkedOtpAccountIds.isEmpty() },
                    groups = vaultGroups,
                    onDismiss = { linkingOtpAccount = null },
                    onLink = { login ->
                        scope.launch {
                            try {
                                vaultRepository.linkOtp(loginId = login.id, totpAccountId = account.id)
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "无法关联此验证码。")
                                return@launch
                            }
                            linkingOtpAccount = null
                            snackbarHostState.showLatestSnackbar("已关联到 ${login.title}。")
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
                            snackbarHostState.showLatestSnackbar("已移入回收站：${account.issuer}。")
                        }
                    },
                )
            }

            permanentlyDeletingAccount?.let { account ->
                PermanentlyDeleteAccountDialog(
                    account = account,
                    onDismiss = { permanentlyDeletingAccount = null },
                    onConfirm = {
                        scope.launch {
                            repository.permanentlyDelete(account)
                            permanentlyDeletingAccount = null
                            snackbarHostState.showLatestSnackbar("已彻底删除 ${account.issuer}。")
                        }
                    },
                )
            }

            qrAccount?.let { account ->
                AccountQrDialog(
                    account = account,
                    onDismiss = { qrAccount = null },
                )
            }

            pendingDuplicateImport?.let { duplicateImport ->
                DuplicateSecretDialog(
                    duplicateCount = duplicateImport.duplicateCount,
                    onDismiss = { pendingDuplicateImport = null },
                    onConfirm = {
                        val accountsToOverwrite = duplicateImport.importedAccounts
                        pendingDuplicateImport = null
                        scope.launch {
                            try {
                                val importedCount = repository.importAccounts(
                                    importedAccounts = accountsToOverwrite,
                                    overwriteExisting = true,
                                )
                                snackbarHostState.showLatestSnackbar("已覆盖并导入 $importedCount 个账号。")
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "覆盖失败。")
                            }
                        }
                    },
                )
            }

            if (showWebDavConfigDialog) {
                WebDavConfigDialog(
                    config = webDavConfig,
                    revealedSecrets = webDavConfigSecrets,
                    onDismiss = {
                        webDavConfigSecrets = null
                        showWebDavConfigDialog = false
                    },
                    onRevealSecrets = {
                        if (isQrAuthPromptVisible) {
                            scope.launch { snackbarHostState.showLatestSnackbar("正在等待系统验证。") }
                        } else if (!isDeviceSecure) {
                            scope.launch { snackbarHostState.showLatestSnackbar("请先设置系统锁屏后再查看密码。") }
                        } else if (activity == null) {
                            scope.launch { snackbarHostState.showLatestSnackbar("无法启动系统验证。") }
                        } else {
                            isQrAuthPromptVisible = true
                            authenticateForSessionAction(
                                title = "查看 WebDAV 密码",
                                subtitle = "验证身份后显示已保存的同步密码",
                                description = "密码会显示在配置弹窗中，请确认周围环境可信。",
                                onSuccess = {
                                    isQrAuthPromptVisible = false
                                    scope.launch {
                                        try {
                                            webDavConfigSecrets = webDavSyncRepository.revealConfigSecrets()
                                        } catch (error: IllegalArgumentException) {
                                            snackbarHostState.showLatestSnackbar(error.message ?: "读取 WebDAV 密码失败。")
                                        }
                                    }
                                },
                                onError = { message ->
                                    isQrAuthPromptVisible = false
                                    scope.launch {
                                        snackbarHostState.showLatestSnackbar(message.ifBlank { "查看密码已取消。" })
                                    }
                                },
                                onFailure = {
                                    isQrAuthPromptVisible = false
                                    scope.launch { snackbarHostState.showLatestSnackbar("未识别，请重试。") }
                                },
                            )
                        }
                    },
                    onSave = { externalUrl, internalUrl, username, password, syncPassword, allowUntrustedHttps, enabled ->
                        scope.launch {
                            try {
                                webDavSyncRepository.saveConfig(
                                    externalUrl = externalUrl,
                                    internalUrl = internalUrl,
                                    username = username,
                                    password = password,
                                    syncPassword = syncPassword,
                                    allowUntrustedHttps = allowUntrustedHttps,
                                    enabled = enabled,
                                )
                                webDavConfigSecrets = null
                                showWebDavConfigDialog = false
                                snackbarHostState.showLatestSnackbar("WebDAV 配置已保存。")
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "WebDAV 配置保存失败。")
                            }
                        }
                    },
                )
            }

            if (showWebDavFailureDetails) {
                WebDavFailureDetailsDialog(
                    items = webDavOutboxItems,
                    onDismiss = { showWebDavFailureDetails = false },
                    onRetry = {
                        scope.launch {
                            isWebDavSyncRunning = true
                            try {
                                val endpoint = webDavSyncRepository.pushNow(appVersion = appVersion)
                                snackbarHostState.showLatestSnackbar("已同步到 WebDAV：$endpoint")
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "同步到 WebDAV 失败。")
                            } catch (error: IOException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "同步到 WebDAV 失败。")
                            } finally {
                                if (scope.coroutineContext.isActive) isWebDavSyncRunning = false
                            }
                        }
                    },
                    onClearExpired = {
                        scope.launch {
                            webDavSyncRepository.clearExpiredFailures()
                            snackbarHostState.showLatestSnackbar("已清除已放弃的同步记录。")
                        }
                    },
                    onCopyDetails = {
                        copyText(
                            context = context,
                            label = "WebDAV sync details",
                            text = webDavOutboxItems.toClipboardText(),
                        )
                        scope.launch { snackbarHostState.showLatestSnackbar("已复制同步详情。") }
                    },
                )
            }

            pendingWebDavPullPreview?.let { preview ->
                WebDavConflictResolutionDialog(
                    preview = preview,
                    onDismiss = { pendingWebDavPullPreview = null },
                    onConfirm = { choices ->
                        scope.launch {
                            isWebDavSyncRunning = true
                            try {
                                val importedCount = webDavSyncRepository.applyPullPreview(
                                    preview = preview,
                                    choices = choices,
                                )
                                pendingWebDavPullPreview = null
                                snackbarHostState.showLatestSnackbar("已按选择同步 $importedCount 条数据。")
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "应用冲突选择失败。")
                            } catch (error: IOException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "应用冲突选择失败。")
                            } finally {
                                if (scope.coroutineContext.isActive) isWebDavSyncRunning = false
                            }
                        }
                    },
                )
            }

            if (showPlaintextWebDavBackupConfirm) {
                PlaintextWebDavBackupConfirmDialog(
                    onDismiss = { showPlaintextWebDavBackupConfirm = false },
                    onConfirm = {
                        showPlaintextWebDavBackupConfirm = false
                        if (isQrAuthPromptVisible) {
                            scope.launch { snackbarHostState.showLatestSnackbar("正在等待系统验证。") }
                        } else if (!isDeviceSecure) {
                            scope.launch { snackbarHostState.showLatestSnackbar("请先设置系统锁屏后再进行明文备份。") }
                        } else if (activity == null) {
                            scope.launch { snackbarHostState.showLatestSnackbar("无法启动系统验证。") }
                        } else {
                            isQrAuthPromptVisible = true
                            authenticateForSessionAction(
                                title = "内网明文备份",
                                subtitle = "验证身份后导出明文备份",
                                description = "明文备份包含 OTP secret 和账号密码。",
                                onSuccess = {
                                    isQrAuthPromptVisible = false
                                    scope.launch {
                                        isWebDavSyncRunning = true
                                        try {
                                            val result = webDavSyncRepository.manualPlaintextBackupToIntranet(appVersion = appVersion)
                                            snackbarHostState.showLatestSnackbar("已明文备份 ${result.fileCount} 个文件到 ${result.folderUrl}")
                                        } catch (error: IllegalArgumentException) {
                                            snackbarHostState.showLatestSnackbar(error.message ?: "内网明文备份失败。")
                                        } catch (error: IOException) {
                                            snackbarHostState.showLatestSnackbar(error.message ?: "内网明文备份失败。")
                                        } finally {
                                            if (scope.coroutineContext.isActive) isWebDavSyncRunning = false
                                        }
                                    }
                                },
                                onError = { message ->
                                    isQrAuthPromptVisible = false
                                    scope.launch {
                                        snackbarHostState.showLatestSnackbar(message.ifBlank { "明文备份已取消。" })
                                    }
                                },
                                onFailure = {
                                    scope.launch { snackbarHostState.showLatestSnackbar("未识别，请重试。") }
                                },
                            )
                        }
                    },
                )
            }

            if (showPlaintextWebDavRestoreFolders) {
                PlaintextWebDavRestoreFolderDialog(
                    folders = plaintextWebDavRestoreFolders,
                    onDismiss = { showPlaintextWebDavRestoreFolders = false },
                    onSelect = { folder ->
                        showPlaintextWebDavRestoreFolders = false
                        pendingPlaintextWebDavRestoreFolder = folder
                    },
                )
            }

            pendingPlaintextWebDavRestoreFolder?.let { folder ->
                PlaintextWebDavRestoreConfirmDialog(
                    folder = folder,
                    onDismiss = { pendingPlaintextWebDavRestoreFolder = null },
                    onConfirm = {
                        pendingPlaintextWebDavRestoreFolder = null
                        scope.launch {
                            isWebDavSyncRunning = true
                            try {
                                val result = webDavSyncRepository.restorePlaintextBackupFolder(folder)
                                localReadError = false
                                showLocalReadError = false
                                localReadRetry += 1
                                snackbarHostState.showLatestSnackbar(
                                    "已从 ${result.folderName} 覆盖恢复：${result.otpCount} 个验证码，${result.vaultLoginCount} 个账号。",
                                )
                            } catch (error: IllegalArgumentException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "恢复明文备份失败。")
                            } catch (error: IOException) {
                                snackbarHostState.showLatestSnackbar(error.message ?: "恢复明文备份失败。")
                            } finally {
                                if (scope.coroutineContext.isActive) isWebDavSyncRunning = false
                            }
                        }
                    },
                )
            }

            backupAction?.let { action ->
                BackupPasswordDialog(
                    action = action,
                    isWorking = isLocalImportRunning,
                    previewError = backupPreviewError,
                    onDismiss = {
                        backupPreviewError = null
                        backupAction = null
                        if (action == BackupAction.Export) pendingExportUri = null
                        if (action == BackupAction.ImportEncrypted) {
                            pendingImportText = null
                        }
                    },
                    onConfirm = { password ->
                        when (action) {
                            BackupAction.Export -> {
                                val uri = pendingExportUri
                                pendingExportUri = null
                                backupAction = null
                                if (uri != null) scope.launch {
                                    try {
                                        val backup = if (password.isEmpty()) {
                                            webDavSyncRepository.exportLocalPlaintextBackup(appVersion)
                                        } else {
                                            webDavSyncRepository.exportLocalEncryptedBackup(password, appVersion)
                                        }
                                        coroutineContext.ensureActive()
                                        context.writeText(uri, backup)
                                        snackbarHostState.showLatestSnackbar("已导出 JSON 备份。")
                                    } catch (error: Exception) {
                                        if (error is CancellationException) throw error
                                        snackbarHostState.showLatestSnackbar(error.message ?: "导出失败。")
                                    }
                                }
                            }

                            BackupAction.ImportEncrypted -> {
                                val backupText = pendingImportText
                                if (backupText == null) {
                                    backupAction = null
                                    scope.launch { snackbarHostState.showLatestSnackbar("未选择备份文件。") }
                                } else if (!isLocalImportRunning) {
                                    // 输入错误时保留已选文件，解密和预览成功后才关闭密码框。
                                    isLocalImportRunning = true
                                    backupPreviewError = null
                                    scope.launch {
                                        try {
                                            pendingLocalBackupImport = PendingLocalBackupImport(
                                                text = backupText,
                                                password = password,
                                                preview = webDavSyncRepository.previewLocalDetectedBackup(backupText, password),
                                            )
                                            backupAction = null
                                            pendingImportText = null
                                        } catch (error: Exception) {
                                            if (error is CancellationException) throw error
                                            coroutineContext.ensureActive()
                                            backupPreviewError = error.message ?: "备份预览失败，请重试。"
                                        } finally {
                                            if (scope.coroutineContext.isActive) isLocalImportRunning = false
                                        }
                                    }
                                }
                            }
                        }
                    },
                )
            }

            pendingLocalBackupImport?.let { pending ->
                val performImport: (Map<String, String>, String?) -> Unit = { choices, revision ->
                    if (!isLocalImportRunning) {
                        isLocalImportRunning = true
                        scope.launch {
                            try {
                                val count = webDavSyncRepository.importLocalDetectedBackup(
                                    text = pending.text, password = pending.password,
                                    localChoices = choices, localRevision = revision,
                                    recoverUnreadableLocalData = localReadError,
                                )
                                pendingLocalBackupImport = null
                                localImportConflict = null
                                localReadError = false
                                showLocalReadError = false
                                localReadRetry += 1
                                snackbarHostState.showLatestSnackbar("已完成备份恢复，写入 $count 条数据。")
                            } catch (conflict: LocalBackupConflictException) {
                                localImportConflict = conflict
                            } catch (duplicate: DuplicateOtpSecretException) {
                                pendingLocalBackupImport = null
                                pendingDuplicateImport = duplicate.toPendingImport()
                            } catch (error: Exception) {
                                if (error is CancellationException) throw error
                                snackbarHostState.showLatestSnackbar(
                                    if (error is IllegalArgumentException) error.message ?: "备份不符合恢复要求。"
                                    else "导入失败，未完成保存，请重试。",
                                )
                            } finally {
                                if (scope.coroutineContext.isActive) isLocalImportRunning = false
                            }
                        }
                    }
                }
                val conflict = localImportConflict
                if (conflict == null) {
                    LocalBackupImportPreviewDialog(
                        preview = pending.preview,
                        recoveringUnreadableData = localReadError,
                        onDismiss = { if (!isLocalImportRunning) pendingLocalBackupImport = null },
                        onConfirm = { performImport(emptyMap(), null) },
                    )
                } else {
                    LocalBackupConflictDialog(conflict, isLocalImportRunning,
                        onDismiss = { if (!isLocalImportRunning) { pendingLocalBackupImport = null; localImportConflict = null } },
                        onConfirm = { performImport(it, conflict.revision) })
                }
            }
        }
    }
}

@Composable
private fun AppLockScreen(
    isDeviceSecure: Boolean,
    isUnlockPromptVisible: Boolean,
    message: String?,
    onUnlock: () -> Unit,
    onOpenSecuritySettings: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(AppBackground)
            .padding(horizontal = 28.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier
                .size(76.dp)
                .clip(RoundedCornerShape(18.dp))
                .background(AppBlue),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = "2A",
                style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.Bold,
                color = Color.White,
            )
        }
        Spacer(modifier = Modifier.height(24.dp))
        Text(
            text = "解锁 2FA",
            style = MaterialTheme.typography.headlineMedium,
            fontWeight = FontWeight.Bold,
            color = AppText,
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = if (isDeviceSecure) {
                "使用指纹、人脸或设备锁屏密码继续。"
            } else {
                "当前设备未设置安全锁屏，无法启用应用解锁。"
            },
            style = MaterialTheme.typography.bodyMedium,
            color = AppMuted,
        )
        message?.let {
            Spacer(modifier = Modifier.height(14.dp))
            Text(
                text = it,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
        Spacer(modifier = Modifier.height(24.dp))
        if (isDeviceSecure) {
            Button(
                onClick = onUnlock,
                enabled = !isUnlockPromptVisible,
                colors = ButtonDefaults.buttonColors(containerColor = AppBlue),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp),
            ) {
                Text(text = if (isUnlockPromptVisible) "等待系统验证" else "解锁")
            }
        } else {
            Button(
                onClick = onOpenSecuritySettings,
                colors = ButtonDefaults.buttonColors(containerColor = AppBlue),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp),
            ) {
                Text(text = "打开系统安全设置")
            }
        }
    }
}

@Composable
private fun ComingSoonTab(
    title: String,
    message: String,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .background(AppBackground)
            .padding(horizontal = 28.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Surface(
            shape = RoundedCornerShape(18.dp),
            color = Color.White,
            border = BorderStroke(1.dp, AppBorder),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 24.dp, vertical = 30.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                    color = AppText,
                )
                Text(
                    text = "功能开发中",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = AppBlue,
                )
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodyMedium,
                    color = AppMuted,
                )
            }
        }
    }
}

@Composable
private fun VaultGroupsContent(
    groups: List<VaultGroup>,
    totalGroups: Int,
    searchQuery: String,
    onSearchQueryChange: (String) -> Unit,
    onOpenGroup: (VaultGroup) -> Unit,
    onDeleteGroup: (VaultGroup) -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .background(AppBackground),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 22.dp, top = 28.dp, end = 22.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "账号",
                    style = MaterialTheme.typography.displaySmall,
                    fontWeight = FontWeight.Bold,
                    color = AppText,
                    letterSpacing = 0.sp,
                )
                Text(
                    text = if (totalGroups == 0) "还没有账号分组" else "$totalGroups 个账号分组",
                    style = MaterialTheme.typography.bodyMedium,
                    color = AppMuted,
                )
            }
            OutlinedTextField(
                value = searchQuery,
                onValueChange = onSearchQueryChange,
                placeholder = { Text(text = "搜索分组或账号") },
                leadingIcon = {
                    Icon(imageVector = Icons.Filled.Search, contentDescription = null, tint = AppMuted)
                },
                singleLine = true,
                shape = RoundedCornerShape(28.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = AppBlue,
                    unfocusedBorderColor = AppBorder,
                    focusedContainerColor = Color.White,
                    unfocusedContainerColor = Color.White,
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 58.dp),
            )
        }

        if (groups.isEmpty()) {
            EmptyAccounts(
                title = if (totalGroups == 0) "还没有账号分组" else "没有匹配分组",
                message = if (totalGroups == 0) {
                    "点击右下角加号，创建 Apple ID、Google、GitHub 等分组。"
                } else {
                    "换一个分组名称、账号或用户名再试。"
                },
                modifier = Modifier.weight(1f),
            )
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(start = 22.dp, top = 2.dp, end = 22.dp, bottom = 18.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                items(groups, key = { group -> group.id }) { group ->
                    VaultGroupCard(
                        group = group,
                        onOpen = { onOpenGroup(group) },
                        onDelete = { onDeleteGroup(group) },
                    )
                }
            }
        }
    }
}

@Composable
private fun VaultGroupCard(
    group: VaultGroup,
    onOpen: () -> Unit,
    onDelete: () -> Unit,
) {
    Card(
        onClick = onOpen,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(8.dp),
        border = BorderStroke(1.dp, AppBorder.copy(alpha = 0.75f)),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
        colors = CardDefaults.cardColors(containerColor = Color.White),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            AccountAvatar(label = group.name)
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text(
                    text = group.name,
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = AppText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = "${group.urlCount} 个网站 · ${group.loginCount} 个账号 · ${group.otpCount} 个 2FA",
                    style = MaterialTheme.typography.bodyMedium,
                    color = AppMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            IconButton(onClick = onDelete) {
                Icon(
                    imageVector = Icons.Filled.Delete,
                    contentDescription = "删除分组",
                    tint = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

@Composable
private fun VaultGroupDetailContent(
    group: VaultGroup,
    urls: List<VaultGroupUrl>,
    logins: List<VaultLogin>,
    totalLogins: Int,
    searchQuery: String,
    onSearchQueryChange: (String) -> Unit,
    otpAccountsById: Map<String, TotpAccount>,
    nowSeconds: Long,
    onBack: () -> Unit,
    onAddUrl: () -> Unit,
    onEditUrl: (VaultGroupUrl) -> Unit,
    onDeleteUrl: (VaultGroupUrl) -> Unit,
    onAddLogin: () -> Unit,
    onDeleteGroup: (VaultGroup) -> Unit,
    onOpenUrl: (VaultGroupUrl) -> Unit,
    onCopyPassword: (VaultLogin) -> Unit,
    onScanOtp: (VaultLogin) -> Unit,
    onViewLogin: (VaultLogin) -> Unit,
    onEditLogin: (VaultLogin) -> Unit,
    onDeleteLogin: (VaultLogin) -> Unit,
    modifier: Modifier = Modifier,
) {
    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .background(AppBackground),
        contentPadding = PaddingValues(start = 22.dp, top = 20.dp, end = 22.dp, bottom = 22.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                IconButton(onClick = onBack) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "返回账号",
                        tint = AppText,
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = group.name,
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold,
                        color = AppText,
                        letterSpacing = 0.sp,
                    )
                    Text(
                        text = "${urls.size} 个网站 · $totalLogins 个账号",
                        style = MaterialTheme.typography.bodyMedium,
                        color = AppMuted,
                    )
                }
                IconButton(onClick = { onDeleteGroup(group) }) {
                    Icon(
                        imageVector = Icons.Filled.Delete,
                        contentDescription = "删除分组",
                        tint = MaterialTheme.colorScheme.error,
                    )
                }
            }
        }

        item {
            SettingsSection(title = "网站") {
                if (urls.isEmpty()) {
                    Text(
                        text = "还没有网站地址。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = AppMuted,
                    )
                } else {
                    urls.forEach { url ->
                        VaultUrlRow(
                            url = url,
                            onOpen = { onOpenUrl(url) },
                            onEdit = { onEditUrl(url) },
                            onDelete = { onDeleteUrl(url) },
                        )
                    }
                }
                OutlinedButton(
                    onClick = onAddUrl,
                    shape = RoundedCornerShape(24.dp),
                    border = BorderStroke(1.dp, AppBorder),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(text = "添加网站")
                }
            }
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "账号密码",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        color = AppText,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = onAddLogin) {
                        Text(text = "添加账号")
                    }
                }
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = onSearchQueryChange,
                    placeholder = { Text(text = "搜索账号、用户名或备注") },
                    leadingIcon = {
                        Icon(imageVector = Icons.Filled.Search, contentDescription = null, tint = AppMuted)
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(28.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = AppBlue,
                        unfocusedBorderColor = AppBorder,
                        focusedContainerColor = Color.White,
                        unfocusedContainerColor = Color.White,
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 58.dp),
                )
            }
        }

        if (logins.isEmpty()) {
            item {
                SettingsSection(title = if (totalLogins == 0) "暂无账号" else "没有匹配账号") {
                    Text(
                        text = if (totalLogins == 0) {
                            "添加账号密码后，可以直接扫码或选择已有 2FA 进行关联。"
                        } else {
                            "换一个关键词再试。"
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = AppMuted,
                    )
                }
            }
        }

        items(logins, key = { login -> login.id }) { login ->
            VaultLoginCard(
                login = login,
                linkedAccounts = login.linkedOtpAccountIds.mapNotNull { id -> otpAccountsById[id] },
                nowSeconds = nowSeconds,
                onCopyPassword = { onCopyPassword(login) },
                onScanOtp = { onScanOtp(login) },
                onView = { onViewLogin(login) },
                onEdit = { onEditLogin(login) },
                onDelete = { onDeleteLogin(login) },
            )
        }
    }
}

@Composable
private fun VaultUrlRow(
    url: VaultGroupUrl,
    onOpen: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    var menuExpanded by remember(url.id) { mutableStateOf(false) }
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            Text(
                text = url.label,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.SemiBold,
                color = AppText,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = url.url,
                style = MaterialTheme.typography.bodyMedium,
                color = AppMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        OutlinedButton(
            onClick = onOpen,
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, AppBorder),
            colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
        ) {
            Text(text = "打开")
        }
        Box {
            IconButton(onClick = { menuExpanded = true }) {
                Icon(Icons.Filled.MoreVert, contentDescription = "网站操作", tint = AppMuted)
            }
            DropdownMenu(expanded = menuExpanded, onDismissRequest = { menuExpanded = false }) {
                DropdownMenuItem(
                    text = { Text("编辑网站") },
                    onClick = {
                        menuExpanded = false
                        onEdit()
                    },
                )
                DropdownMenuItem(
                    text = { Text("删除网站", color = MaterialTheme.colorScheme.error) },
                    onClick = {
                        menuExpanded = false
                        onDelete()
                    },
                )
            }
        }
    }
}

@Composable
private fun VaultLoginCard(
    login: VaultLogin,
    linkedAccounts: List<TotpAccount>,
    nowSeconds: Long,
    onCopyPassword: () -> Unit,
    onScanOtp: () -> Unit,
    onView: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    val context = LocalContext.current
    var menuExpanded by rememberSaveable(login.id) { mutableStateOf(false) }

    Surface(
        shape = RoundedCornerShape(8.dp),
        color = Color.White,
        border = BorderStroke(1.dp, AppBorder.copy(alpha = 0.75f)),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 16.dp, top = 16.dp, end = 10.dp, bottom = 16.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = login.title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = AppText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = login.username,
                    style = MaterialTheme.typography.bodyMedium,
                    color = AppMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    TextButton(
                        onClick = onCopyPassword,
                        contentPadding = PaddingValues(horizontal = 0.dp, vertical = 0.dp),
                        colors = ButtonDefaults.textButtonColors(contentColor = AppBlue),
                        modifier = Modifier.height(30.dp),
                    ) {
                        Text(text = "复制密码")
                    }
                    linkedAccounts.firstOrNull()?.let { account ->
                        TextButton(
                            onClick = { copyCode(context, account, account.currentCodeViaRust(nowSeconds)) },
                            contentPadding = PaddingValues(horizontal = 0.dp, vertical = 0.dp),
                            colors = ButtonDefaults.textButtonColors(contentColor = AppGreen),
                            modifier = Modifier.height(30.dp),
                        ) {
                            Text(text = "复制验证码")
                        }
                    }
                }
                if (linkedAccounts.isEmpty()) {
                    Text(
                        text = "未关联 2FA",
                        style = MaterialTheme.typography.bodySmall,
                        color = AppAmber,
                    )
                } else {
                    linkedAccounts.forEach { account ->
                        Text(
                            text = "2FA：${account.issuer} / ${account.accountName}",
                            style = MaterialTheme.typography.bodySmall,
                            color = AppMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                if (login.notes.isNotBlank()) {
                    Text(
                        text = login.notes,
                        style = MaterialTheme.typography.bodySmall,
                        color = AppMuted,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            Box {
                IconButton(
                    onClick = { menuExpanded = true },
                    colors = IconButtonDefaults.iconButtonColors(contentColor = AppMuted),
                ) {
                    Icon(imageVector = Icons.Filled.MoreVert, contentDescription = "账号操作")
                }
                DropdownMenu(
                    expanded = menuExpanded,
                    onDismissRequest = { menuExpanded = false },
                ) {
                    DropdownMenuItem(
                        text = { Text(text = "查看") },
                        onClick = {
                            menuExpanded = false
                            onView()
                        },
                    )
                    if (linkedAccounts.isEmpty()) {
                        DropdownMenuItem(
                            text = { Text(text = "扫码关联 2FA") },
                            onClick = {
                                menuExpanded = false
                                onScanOtp()
                            },
                        )
                    }
                    DropdownMenuItem(
                        text = { Text(text = "编辑") },
                        leadingIcon = { Icon(imageVector = Icons.Filled.Edit, contentDescription = null) },
                        onClick = {
                            menuExpanded = false
                            onEdit()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(text = "删除") },
                        leadingIcon = { Icon(imageVector = Icons.Filled.Delete, contentDescription = null) },
                        onClick = {
                            menuExpanded = false
                            onDelete()
                        },
                    )
                }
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
    linkedVaultLoginsByOtpId: Map<String, List<VaultLogin>>,
    onScan: () -> Unit,
    onEdit: (TotpAccount) -> Unit,
    onShowQr: (TotpAccount) -> Unit,
    onIncrementHotpCounter: (TotpAccount) -> Unit,
    onLinkToVaultLogin: (TotpAccount) -> Unit,
    onUnlinkFromVaultLogin: (TotpAccount) -> Unit,
    onReorder: (List<TotpAccount>) -> Unit,
    onDelete: (TotpAccount) -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .background(AppBackground),
    ) {
        HomeHeader(
            totalAccounts = totalAccounts,
            searchQuery = searchQuery,
            onSearchQueryChange = onSearchQueryChange,
        )

        if (accounts.isEmpty()) {
            EmptyAccounts(
                title = if (totalAccounts == 0) "还没有验证码" else "没有匹配账号",
                message = if (totalAccounts == 0) {
                    "点击右下角加号，粘贴 otpauth:// 或迁移链接，扫描二维码，或手动输入 issuer、账号和 Base32 secret。"
                } else {
                    "换一个 issuer 或账号关键词再试。"
                },
                modifier = Modifier.weight(1f),
            )
        } else {
            AccountList(
                accounts = accounts,
                nowSeconds = nowSeconds,
                linkedVaultLoginsByOtpId = linkedVaultLoginsByOtpId,
                onEdit = onEdit,
                onShowQr = onShowQr,
                onIncrementHotpCounter = onIncrementHotpCounter,
                onLinkToVaultLogin = onLinkToVaultLogin,
                onUnlinkFromVaultLogin = onUnlinkFromVaultLogin,
                onReorder = onReorder,
                onDelete = onDelete,
                modifier = Modifier.weight(1f),
            )
        }

        HomeQuickActions(
            onScan = onScan,
        )
    }
}

@Composable
private fun SettingsContent(
    deletedCount: Int,
    webDavConfig: WebDavSyncConfig?,
    webDavSyncState: WebDavSyncState,
    isWebDavSyncRunning: Boolean,
    hasWebDavFailureDetails: Boolean,
    onExportBackup: () -> Unit,
    onImportBackup: () -> Unit,
    onOpenWebDavConfig: () -> Unit,
    onTestWebDav: () -> Unit,
    onPushWebDav: () -> Unit,
    onPullWebDav: () -> Unit,
    onPlaintextWebDavBackup: () -> Unit,
    onPlaintextWebDavRestore: () -> Unit,
    onOpenWebDavFailureDetails: () -> Unit,
    onOpenTrash: () -> Unit,
    modifier: Modifier = Modifier,
) {
    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .background(AppBackground),
        contentPadding = PaddingValues(start = 22.dp, top = 28.dp, end = 22.dp, bottom = 22.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "设置",
                    style = MaterialTheme.typography.displaySmall,
                    fontWeight = FontWeight.Bold,
                    color = AppText,
                    letterSpacing = 0.sp,
                )
                Text(
                    text = "备份、恢复和回收站",
                    style = MaterialTheme.typography.bodyMedium,
                    color = AppMuted,
                )
            }
        }

        item {
            SettingsSection(title = "备份") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = onExportBackup,
                        shape = RoundedCornerShape(24.dp),
                        border = BorderStroke(1.dp, AppBorder),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(text = "导出备份")
                    }
                    OutlinedButton(
                        onClick = onImportBackup,
                        shape = RoundedCornerShape(24.dp),
                        border = BorderStroke(1.dp, AppBorder),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(text = "导入备份")
                    }
                }
            }
        }

        item {
            SettingsSection(title = "WebDAV 同步") {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = webDavConfig?.let { "已配置：${it.username}" } ?: "尚未配置 WebDAV",
                            style = MaterialTheme.typography.bodyLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = AppText,
                        )
                        Text(
                            text = webDavConfig?.let { config ->
                                buildList {
                                    if (config.internalUrl.isNotBlank()) add("内网：${config.internalUrl}")
                                    if (config.externalUrl.isNotBlank()) add("外网：${config.externalUrl}")
                                    if (config.allowUntrustedHttps) add("HTTPS 证书校验：允许不受信任证书")
                                }.joinToString("\n")
                            } ?: "自动同步使用加密快照；内网明文备份只在手动确认后执行。",
                            style = MaterialTheme.typography.bodySmall,
                            color = AppMuted,
                        )
                    }

                    Text(
                        text = buildString {
                            append("待同步：${webDavSyncState.pendingCount}")
                            if (webDavSyncState.expiredCount > 0) {
                                append("；已放弃：${webDavSyncState.expiredCount}")
                            }
                            webDavSyncState.lastSuccessAtEpochSeconds?.let { epoch ->
                                append("；上次成功：${formatEpochSeconds(epoch)}")
                            }
                            webDavSyncState.lastError?.let { error ->
                                append("\n最近错误：$error")
                            }
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = if (webDavSyncState.lastError == null) AppMuted else MaterialTheme.colorScheme.error,
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        OutlinedButton(
                            onClick = onOpenWebDavConfig,
                            shape = RoundedCornerShape(24.dp),
                            border = BorderStroke(1.dp, AppBorder),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(text = "配置")
                        }
                        OutlinedButton(
                            onClick = onTestWebDav,
                            enabled = !isWebDavSyncRunning && webDavConfig != null,
                            shape = RoundedCornerShape(24.dp),
                            border = BorderStroke(1.dp, AppBorder),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(text = "测试")
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        OutlinedButton(
                            onClick = onPushWebDav,
                            enabled = !isWebDavSyncRunning && webDavConfig != null,
                            shape = RoundedCornerShape(24.dp),
                            border = BorderStroke(1.dp, AppBorder),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(text = "同步到远端")
                        }
                        OutlinedButton(
                            onClick = onPullWebDav,
                            enabled = !isWebDavSyncRunning && webDavConfig != null,
                            shape = RoundedCornerShape(24.dp),
                            border = BorderStroke(1.dp, AppBorder),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(text = "从远端恢复")
                        }
                    }

                    OutlinedButton(
                        onClick = onOpenWebDavFailureDetails,
                        enabled = hasWebDavFailureDetails,
                        shape = RoundedCornerShape(24.dp),
                        border = BorderStroke(1.dp, AppBorder),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = "查看同步详情")
                    }

                    OutlinedButton(
                        onClick = onPlaintextWebDavBackup,
                        enabled = !isWebDavSyncRunning && webDavConfig?.internalUrl?.isNotBlank() == true,
                        shape = RoundedCornerShape(24.dp),
                        border = BorderStroke(1.dp, AppBorder),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AppAmber),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = "内网明文备份")
                    }
                    OutlinedButton(
                        onClick = onPlaintextWebDavRestore,
                        enabled = !isWebDavSyncRunning && webDavConfig?.internalUrl?.isNotBlank() == true,
                        shape = RoundedCornerShape(24.dp),
                        border = BorderStroke(1.dp, AppBorder),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = "WebDAV 备份恢复")
                    }
                }
            }
        }

        item {
            SettingsSection(title = "回收站") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = if (deletedCount == 0) "回收站为空" else "$deletedCount 个已删除账号",
                            style = MaterialTheme.typography.bodyLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = AppText,
                        )
                        Text(
                            text = "已删除账号默认保留 30 天。",
                            style = MaterialTheme.typography.bodyMedium,
                            color = AppMuted,
                        )
                    }
                    OutlinedButton(
                        onClick = onOpenTrash,
                        shape = RoundedCornerShape(24.dp),
                        border = BorderStroke(1.dp, AppBorder),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                    ) {
                        Text(text = "查看")
                    }
                }
                if (deletedCount == 0) {
                    Text(
                        text = "删除账号后可在这里进入回收站恢复或彻底删除。",
                        style = MaterialTheme.typography.bodySmall,
                        color = AppMuted,
                    )
                }
            }
        }
    }
}

@Composable
private fun TrashContent(
    deletedAccounts: List<TotpAccount>,
    deletedVaultGroups: List<VaultGroup>,
    deletedVaultLogins: List<VaultLogin>,
    onBack: () -> Unit,
    onRestore: (TotpAccount) -> Unit,
    onPermanentlyDelete: (TotpAccount) -> Unit,
    onRestoreVaultLogin: (VaultLogin) -> Unit,
    onPermanentlyDeleteVaultLogin: (VaultLogin) -> Unit,
    onRestoreVaultGroup: (VaultGroup) -> Unit,
    onPermanentlyDeleteVaultGroup: (VaultGroup) -> Unit,
    modifier: Modifier = Modifier,
) {
    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .background(AppBackground),
        contentPadding = PaddingValues(start = 22.dp, top = 20.dp, end = 22.dp, bottom = 22.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                IconButton(onClick = onBack) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "返回设置",
                        tint = AppText,
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "回收站",
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold,
                        color = AppText,
                        letterSpacing = 0.sp,
                    )
                    Text(
                        text = "默认保留 30 天，过期后自动清理。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = AppMuted,
                    )
                }
            }
        }

        if (deletedAccounts.isEmpty() && deletedVaultGroups.isEmpty() && deletedVaultLogins.isEmpty()) {
            item {
                SettingsSection(title = "暂无内容") {
                    Text(
                        text = "回收站为空。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = AppMuted,
                    )
                }
            }
        }

        if (deletedVaultGroups.isNotEmpty()) {
            item {
                Text(
                    text = "密码库分组",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = AppText,
                )
            }
        }

        items(deletedVaultGroups, key = { group -> "vault-group-${group.id}" }) { group ->
            DeletedVaultGroupItem(
                group = group,
                onRestore = { onRestoreVaultGroup(group) },
                onPermanentlyDelete = { onPermanentlyDeleteVaultGroup(group) },
            )
        }

        if (deletedVaultLogins.isNotEmpty()) {
            item {
                Text(
                    text = "密码库账号",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = AppText,
                )
            }
        }

        items(deletedVaultLogins, key = { login -> "vault-${login.id}" }) { login ->
            DeletedVaultLoginItem(
                login = login,
                onRestore = { onRestoreVaultLogin(login) },
                onPermanentlyDelete = { onPermanentlyDeleteVaultLogin(login) },
            )
        }

        if (deletedAccounts.isNotEmpty()) {
            item {
                Text(
                    text = "2FA 账号",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = AppText,
                )
            }
        }

        items(deletedAccounts, key = { account -> account.id }) { account ->
            DeletedAccountItem(
                account = account,
                onRestore = { onRestore(account) },
                onPermanentlyDelete = { onPermanentlyDelete(account) },
            )
        }
    }
}

@Composable
private fun SettingsSection(
    title: String,
    content: @Composable ColumnScope.() -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = Color.White,
        border = BorderStroke(1.dp, AppBorder),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                color = AppText,
            )
            content()
        }
    }
}

@Composable
private fun WebDavFailureDetailsDialog(
    items: List<SyncOutboxItem>,
    onDismiss: () -> Unit,
    onRetry: () -> Unit,
    onClearExpired: () -> Unit,
    onCopyDetails: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "同步详情") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 520.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                if (items.isEmpty()) {
                    Text(
                        text = "暂无待同步或已放弃记录。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = AppMuted,
                    )
                } else {
                    items.forEach { item ->
                        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(
                                text = item.operationLabel,
                                style = MaterialTheme.typography.bodyLarge,
                                fontWeight = FontWeight.SemiBold,
                                color = AppText,
                            )
                            Text(
                                text = "${item.status.toSyncStatusText()} · 尝试 ${item.attempts} 次 · ${formatEpochSeconds(item.updatedAtEpochSeconds)}",
                                style = MaterialTheme.typography.bodySmall,
                                color = AppMuted,
                            )
                            item.lastError?.takeIf { error -> error.isNotBlank() }?.let { error ->
                                Text(
                                    text = error,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                        }
                        HorizontalDivider(color = AppBorder)
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = onCopyDetails,
                        enabled = items.isNotEmpty(),
                        shape = RoundedCornerShape(24.dp),
                        border = BorderStroke(1.dp, AppBorder),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(text = "复制详情")
                    }
                    OutlinedButton(
                        onClick = onClearExpired,
                        enabled = items.any { item -> item.status == "EXPIRED" },
                        shape = RoundedCornerShape(24.dp),
                        border = BorderStroke(1.dp, AppBorder),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AppAmber),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(text = "清除已放弃")
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = onRetry,
                enabled = items.any { item -> item.status == "PENDING" },
            ) {
                Text(text = "立即重试")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(text = "关闭")
            }
        },
    )
}

@Composable
private fun WebDavConflictResolutionDialog(
    preview: WebDavPullPreview,
    onDismiss: () -> Unit,
    onConfirm: (Map<String, WebDavConflictChoice>) -> Unit,
) {
    var choices by remember(preview) {
        mutableStateOf(preview.conflicts.associate { conflict -> conflict.key to conflict.defaultChoice })
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "确认同步冲突") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 560.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "发现 ${preview.conflicts.size} 条本地和远端都更新过的数据。请逐条选择保留哪一侧；默认已选更新时间较晚的一侧。",
                    style = MaterialTheme.typography.bodyMedium,
                    color = AppMuted,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = {
                            choices = preview.conflicts.associate { conflict ->
                                conflict.key to WebDavConflictChoice.LOCAL
                            }
                        },
                        shape = RoundedCornerShape(24.dp),
                        border = BorderStroke(1.dp, AppBorder),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(text = "全部选本地")
                    }
                    OutlinedButton(
                        onClick = {
                            choices = preview.conflicts.associate { conflict ->
                                conflict.key to WebDavConflictChoice.REMOTE
                            }
                        },
                        shape = RoundedCornerShape(24.dp),
                        border = BorderStroke(1.dp, AppBorder),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(text = "全部选远端")
                    }
                }
                preview.conflicts.forEachIndexed { index, conflict ->
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = "${index + 1}. ${conflict.title}",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = AppText,
                        )
                        Text(
                            text = conflict.defaultChoiceHint(),
                            style = MaterialTheme.typography.bodySmall,
                            color = AppMuted,
                        )
                        ConflictChoiceCard(
                            title = "本地",
                            summary = conflict.localSummary,
                            selected = choices[conflict.key] == WebDavConflictChoice.LOCAL,
                            onClick = {
                                choices = choices + (conflict.key to WebDavConflictChoice.LOCAL)
                            },
                        )
                        ConflictChoiceCard(
                            title = "远端",
                            summary = conflict.remoteSummary,
                            selected = choices[conflict.key] == WebDavConflictChoice.REMOTE,
                            onClick = {
                                choices = choices + (conflict.key to WebDavConflictChoice.REMOTE)
                            },
                        )
                        HorizontalDivider(color = AppBorder)
                    }
                }
            }
        },
        confirmButton = {
            Button(onClick = { onConfirm(choices) }) {
                Text(text = "按选择同步")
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
private fun ConflictChoiceCard(
    title: String,
    summary: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        modifier = Modifier.clickable(onClick = onClick),
        shape = RoundedCornerShape(8.dp),
        color = if (selected) Color(0xFFEFF6FF) else Color.White,
        border = BorderStroke(1.dp, if (selected) AppBlue else AppBorder),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(10.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            RadioButton(
                selected = selected,
                onClick = onClick,
            )
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = AppText,
                )
                Text(
                    text = summary,
                    style = MaterialTheme.typography.bodySmall,
                    color = AppMuted,
                )
            }
        }
    }
}

@Composable
private fun DeletedAccountItem(
    account: TotpAccount,
    onRestore: () -> Unit,
    onPermanentlyDelete: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = Color.White,
        border = BorderStroke(1.dp, AppBorder),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    text = account.issuer,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = AppText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = account.accountName,
                    style = MaterialTheme.typography.bodyMedium,
                    color = AppMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = onRestore,
                    shape = RoundedCornerShape(24.dp),
                    border = BorderStroke(1.dp, AppBorder),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                    modifier = Modifier.weight(1f),
                ) {
                    Text(text = "恢复")
                }
                OutlinedButton(
                    onClick = onPermanentlyDelete,
                    shape = RoundedCornerShape(24.dp),
                    border = BorderStroke(1.dp, AppBorder),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.weight(1f),
                ) {
                    Text(text = "彻底删除")
                }
            }
        }
    }
}

@Composable
private fun DeletedVaultGroupItem(
    group: VaultGroup,
    onRestore: () -> Unit,
    onPermanentlyDelete: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = Color.White,
        border = BorderStroke(1.dp, AppBorder),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    text = group.name,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = AppText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = "${group.urlCount} 个网站 · ${group.loginCount} 个账号 · ${group.otpCount} 个 2FA",
                    style = MaterialTheme.typography.bodyMedium,
                    color = AppMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = onRestore,
                    shape = RoundedCornerShape(24.dp),
                    border = BorderStroke(1.dp, AppBorder),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                    modifier = Modifier.weight(1f),
                ) {
                    Text(text = "恢复")
                }
                OutlinedButton(
                    onClick = onPermanentlyDelete,
                    shape = RoundedCornerShape(24.dp),
                    border = BorderStroke(1.dp, AppBorder),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.weight(1f),
                ) {
                    Text(text = "彻底删除")
                }
            }
        }
    }
}

@Composable
private fun DeletedVaultLoginItem(
    login: VaultLogin,
    onRestore: () -> Unit,
    onPermanentlyDelete: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = Color.White,
        border = BorderStroke(1.dp, AppBorder),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    text = login.title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = AppText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = login.username,
                    style = MaterialTheme.typography.bodyMedium,
                    color = AppMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = onRestore,
                    shape = RoundedCornerShape(24.dp),
                    border = BorderStroke(1.dp, AppBorder),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                    modifier = Modifier.weight(1f),
                ) {
                    Text(text = "恢复")
                }
                OutlinedButton(
                    onClick = onPermanentlyDelete,
                    shape = RoundedCornerShape(24.dp),
                    border = BorderStroke(1.dp, AppBorder),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.weight(1f),
                ) {
                    Text(text = "彻底删除")
                }
            }
        }
    }
}

@Composable
private fun HomeHeader(
    totalAccounts: Int,
    searchQuery: String,
    onSearchQueryChange: (String) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 22.dp, top = 28.dp, end = 22.dp, bottom = 16.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "2FA",
                    style = MaterialTheme.typography.displaySmall,
                    fontWeight = FontWeight.Bold,
                    color = AppText,
                    letterSpacing = 0.sp,
                )
                Text(
                    text = if (totalAccounts == 0) "还没有保存的验证码" else "$totalAccounts 个验证码账号",
                    style = MaterialTheme.typography.bodyMedium,
                    color = AppMuted,
                )
            }
            Surface(
                shape = CircleShape,
                color = Color.White,
                border = BorderStroke(1.dp, AppBorder),
            ) {
                Text(
                    text = "2A",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = AppBlue,
                    modifier = Modifier.padding(horizontal = 11.dp, vertical = 10.dp),
                )
            }
        }

        OutlinedTextField(
            value = searchQuery,
            onValueChange = onSearchQueryChange,
            placeholder = { Text(text = "搜索账号或服务") },
            leadingIcon = {
                Icon(imageVector = Icons.Filled.Search, contentDescription = null, tint = AppMuted)
            },
            singleLine = true,
            shape = RoundedCornerShape(28.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = AppBlue,
                unfocusedBorderColor = AppBorder,
                focusedContainerColor = Color.White,
                unfocusedContainerColor = Color.White,
            ),
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 58.dp),
        )
    }
}

@Composable
private fun HomeQuickActions(
    onScan: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 22.dp, end = 22.dp, bottom = 14.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        OutlinedButton(
            onClick = onScan,
            shape = RoundedCornerShape(28.dp),
            border = BorderStroke(1.dp, AppBlue.copy(alpha = 0.35f)),
            colors = ButtonDefaults.outlinedButtonColors(
                containerColor = Color.White,
                contentColor = AppBlue,
            ),
            modifier = Modifier
                .fillMaxWidth()
                .height(56.dp),
        ) {
            Text(
                text = "扫描二维码添加账号",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

@Composable
private fun HomeBottomBar(
    selectedTab: HomeTab,
    onTabSelected: (HomeTab) -> Unit,
) {
    NavigationBar(
        containerColor = Color.White,
        tonalElevation = 0.dp,
        modifier = Modifier
            .border(width = 1.dp, color = AppBorder.copy(alpha = 0.65f))
            .navigationBarsPadding(),
    ) {
        NavigationBarItem(
            selected = selectedTab == HomeTab.Accounts,
            onClick = { onTabSelected(HomeTab.Accounts) },
            icon = {
                BottomNavIcon(
                    drawableRes = R.drawable.ic_nav_accounts,
                    selected = selectedTab == HomeTab.Accounts,
                )
            },
            label = { Text(text = "账号") },
            colors = bottomNavItemColors(),
        )
        NavigationBarItem(
            selected = selectedTab == HomeTab.Codes,
            onClick = { onTabSelected(HomeTab.Codes) },
            icon = {
                BottomNavIcon(
                    drawableRes = R.drawable.ic_nav_shield,
                    selected = selectedTab == HomeTab.Codes,
                )
            },
            label = { Text(text = "验证码") },
            colors = NavigationBarItemDefaults.colors(
                selectedIconColor = AppBlue,
                selectedTextColor = AppBlue,
                indicatorColor = AppBlue.copy(alpha = 0.10f),
            ),
        )
        NavigationBarItem(
            selected = selectedTab == HomeTab.Settings,
            onClick = { onTabSelected(HomeTab.Settings) },
            icon = {
                BottomNavIcon(
                    drawableRes = R.drawable.ic_nav_settings,
                    selected = selectedTab == HomeTab.Settings,
                )
            },
            label = { Text(text = "设置") },
            colors = bottomNavItemColors(),
        )
    }
}

@Composable
private fun bottomNavItemColors() =
    NavigationBarItemDefaults.colors(
        selectedIconColor = AppBlue,
        selectedTextColor = AppBlue,
        indicatorColor = AppBlue.copy(alpha = 0.10f),
        unselectedIconColor = AppMuted,
        unselectedTextColor = AppMuted,
    )

@Composable
private fun BottomNavIcon(
    @DrawableRes drawableRes: Int,
    selected: Boolean,
) {
    Box(
        modifier = Modifier
            .size(24.dp)
            .clip(CircleShape)
            .background(if (selected) AppBlue.copy(alpha = 0.12f) else Color.Transparent),
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            painter = painterResource(id = drawableRes),
            contentDescription = null,
            tint = if (selected) AppBlue else AppMuted,
            modifier = Modifier.size(20.dp),
        )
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
    linkedVaultLoginsByOtpId: Map<String, List<VaultLogin>>,
    onEdit: (TotpAccount) -> Unit,
    onShowQr: (TotpAccount) -> Unit,
    onIncrementHotpCounter: (TotpAccount) -> Unit,
    onLinkToVaultLogin: (TotpAccount) -> Unit,
    onUnlinkFromVaultLogin: (TotpAccount) -> Unit,
    onReorder: (List<TotpAccount>) -> Unit,
    onDelete: (TotpAccount) -> Unit,
    modifier: Modifier = Modifier,
) {
    var orderedAccounts by remember { mutableStateOf(accounts) }
    var draggedAccountId by remember { mutableStateOf<String?>(null) }
    var dragOffsetY by remember { mutableStateOf(0f) }
    var dragTargetIndex by remember { mutableStateOf<Int?>(null) }
    var autoScrollJob by remember { mutableStateOf<Job?>(null) }
    val listState = rememberLazyListState()
    val dragScope = rememberCoroutineScope()
    val isDragging = draggedAccountId != null

    LaunchedEffect(accounts) {
        if (!isDragging) {
            orderedAccounts = accounts
        }
    }

    fun finishDrag() {
        autoScrollJob?.cancel()
        autoScrollJob = null
        val draggedId = draggedAccountId
        val fromIndex = orderedAccounts.indexOfFirst { account -> account.id == draggedId }
        val toIndex = dragTargetIndex ?: fromIndex
        val reordered = if (
            draggedId != null &&
            fromIndex in orderedAccounts.indices &&
            toIndex in orderedAccounts.indices &&
            fromIndex != toIndex
        ) {
            orderedAccounts.toMutableList().apply {
                add(toIndex, removeAt(fromIndex))
            }
        } else {
            orderedAccounts
        }
        orderedAccounts = reordered
        draggedAccountId = null
        dragOffsetY = 0f
        dragTargetIndex = null
        onReorder(reordered)
    }

    fun stopAutoScroll() {
        autoScrollJob?.cancel()
        autoScrollJob = null
    }

    fun updateAutoScroll(pointerY: Float) {
        val viewportStart = listState.layoutInfo.viewportStartOffset.toFloat()
        val viewportEnd = listState.layoutInfo.viewportEndOffset.toFloat()
        val edgeSize = 96f
        val scrollDelta = when {
            pointerY < viewportStart + edgeSize -> -((viewportStart + edgeSize - pointerY) / edgeSize * 28f)
            pointerY > viewportEnd - edgeSize -> ((pointerY - (viewportEnd - edgeSize)) / edgeSize * 28f)
            else -> 0f
        }.coerceIn(-28f, 28f)

        if (scrollDelta == 0f) {
            stopAutoScroll()
            return
        }
        if (autoScrollJob?.isActive == true) {
            return
        }
        autoScrollJob = dragScope.launch {
            while (true) {
                listState.scrollBy(scrollDelta)
                delay(16)
            }
        }
    }

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 22.dp, top = 2.dp, end = 22.dp, bottom = 18.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        items(orderedAccounts, key = { account -> account.id }) { account ->
            val isCurrentDrag = draggedAccountId == account.id
            AccountCard(
                account = account,
                nowSeconds = nowSeconds,
                linkedLogins = linkedVaultLoginsByOtpId[account.id].orEmpty(),
                dragAreaModifier = Modifier.pointerInput(account.id, orderedAccounts) {
                    detectDragGesturesAfterLongPress(
                        onDragStart = {
                            draggedAccountId = account.id
                            dragOffsetY = 0f
                            dragTargetIndex = orderedAccounts.indexOfFirst { item -> item.id == account.id }
                        },
                        onDragCancel = {
                            stopAutoScroll()
                            draggedAccountId = null
                            dragOffsetY = 0f
                            dragTargetIndex = null
                        },
                        onDragEnd = {
                            finishDrag()
                        },
                        onDrag = { change, dragAmount ->
                            change.consume()
                            val fromIndex = orderedAccounts.indexOfFirst { item -> item.id == account.id }
                            if (fromIndex == -1) {
                                return@detectDragGesturesAfterLongPress
                            }
                            dragOffsetY += dragAmount.y
                            val draggedInfo = listState.layoutInfo.visibleItemsInfo.firstOrNull { item -> item.key == account.id }
                                ?: return@detectDragGesturesAfterLongPress
                            updateAutoScroll(draggedInfo.offset + draggedInfo.size / 2f + dragOffsetY)
                            val draggedCenter = draggedInfo.offset + draggedInfo.size / 2f + dragOffsetY
                            val visibleItems = listState.layoutInfo.visibleItemsInfo
                            val targetInfo = visibleItems.firstOrNull { item ->
                                item.key != account.id &&
                                    draggedCenter >= item.offset &&
                                    draggedCenter <= item.offset + item.size
                            } ?: visibleItems
                                .filter { item -> item.key != account.id }
                                .minByOrNull { item ->
                                    kotlin.math.abs(draggedCenter - (item.offset + item.size / 2f))
                                }
                                ?: return@detectDragGesturesAfterLongPress
                            dragTargetIndex = orderedAccounts.indexOfFirst { item -> item.id == targetInfo.key }
                        },
                    )
                },
                dragOffsetY = if (isCurrentDrag) dragOffsetY else 0f,
                onEdit = { onEdit(account) },
                onShowQr = { onShowQr(account) },
                onIncrementHotpCounter = { onIncrementHotpCounter(account) },
                onLinkToVaultLogin = { onLinkToVaultLogin(account) },
                onUnlinkFromVaultLogin = { onUnlinkFromVaultLogin(account) },
                onDelete = { onDelete(account) },
            )
        }
    }
}

@Composable
private fun AccountCard(
    account: TotpAccount,
    nowSeconds: Long,
    linkedLogins: List<VaultLogin>,
    dragAreaModifier: Modifier,
    dragOffsetY: Float,
    onEdit: () -> Unit,
    onShowQr: () -> Unit,
    onIncrementHotpCounter: () -> Unit,
    onLinkToVaultLogin: () -> Unit,
    onUnlinkFromVaultLogin: () -> Unit,
    onDelete: () -> Unit,
) {
    val context = LocalContext.current
    val code = account.currentCodeViaRust(nowSeconds)
    val hasCountdown = account.type == OtpType.TOTP || account.type == OtpType.STEAM
    val remaining = if (hasCountdown) account.secondsRemainingViaRust(nowSeconds) else 0
    val progress = if (hasCountdown) {
        remaining.toFloat() / account.periodSeconds.toFloat()
    } else {
        1f
    }
    var menuExpanded by rememberSaveable(account.id) { mutableStateOf(false) }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .zIndex(if (dragOffsetY != 0f) 1f else 0f)
            .graphicsLayer {
                translationY = dragOffsetY
                shadowElevation = if (dragOffsetY != 0f) 8.dp.toPx() else 0f
            },
        shape = RoundedCornerShape(8.dp),
        border = BorderStroke(1.dp, AppBorder.copy(alpha = 0.75f)),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
        colors = CardDefaults.cardColors(containerColor = Color.White),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 16.dp, top = 16.dp, end = 10.dp, bottom = 16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            AccountAvatar(label = account.issuer)
            Spacer(modifier = Modifier.width(14.dp))

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Column(
                    modifier = dragAreaModifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(3.dp),
                ) {
                    Text(
                        text = account.issuer,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = AppText,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = account.accountName,
                        style = MaterialTheme.typography.bodyMedium,
                        color = AppMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = when (account.type) {
                            OtpType.TOTP -> "TOTP · ${account.periodSeconds} 秒"
                            OtpType.HOTP -> "HOTP · 计数器 ${account.counter}"
                            OtpType.STEAM -> "Steam · ${account.periodSeconds} 秒"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = AppMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (linkedLogins.isNotEmpty()) {
                        Text(
                            text = "关联账号：${linkedLogins.joinToString { login -> login.title }}",
                            style = MaterialTheme.typography.bodySmall,
                            color = AppGreen,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Text(
                        text = formatCode(code),
                        style = MaterialTheme.typography.displaySmall.copy(letterSpacing = 1.sp),
                        fontWeight = FontWeight.Bold,
                        color = AppBlue,
                        maxLines = 1,
                    )
                }
                TextButton(
                    onClick = { copyCode(context, account, code) },
                    contentPadding = PaddingValues(horizontal = 0.dp, vertical = 0.dp),
                    colors = ButtonDefaults.textButtonColors(contentColor = AppBlue),
                    modifier = Modifier.height(30.dp),
                ) {
                    Text(text = "复制验证码")
                }
                if (account.type == OtpType.HOTP) {
                    TextButton(
                        onClick = onIncrementHotpCounter,
                        contentPadding = PaddingValues(horizontal = 0.dp, vertical = 0.dp),
                        colors = ButtonDefaults.textButtonColors(contentColor = AppAmber),
                        modifier = Modifier.height(30.dp),
                    ) {
                        Text(text = "下一个 HOTP")
                    }
                }
            }

            Spacer(modifier = Modifier.width(8.dp))

            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.SpaceBetween,
            ) {
                Box {
                    IconButton(
                        onClick = { menuExpanded = true },
                        colors = IconButtonDefaults.iconButtonColors(contentColor = AppMuted),
                    ) {
                        Icon(imageVector = Icons.Filled.MoreVert, contentDescription = "账号操作")
                    }
                    DropdownMenu(
                        expanded = menuExpanded,
                        onDismissRequest = { menuExpanded = false },
                    ) {
                        DropdownMenuItem(
                            text = { Text(text = "编辑") },
                            leadingIcon = { Icon(imageVector = Icons.Filled.Edit, contentDescription = null) },
                            onClick = {
                                menuExpanded = false
                                onEdit()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(text = "显示二维码") },
                            onClick = {
                                menuExpanded = false
                                onShowQr()
                            },
                        )
                        if (linkedLogins.isEmpty()) {
                            DropdownMenuItem(
                                text = { Text(text = "关联到账号") },
                                onClick = {
                                    menuExpanded = false
                                    onLinkToVaultLogin()
                                },
                            )
                        } else {
                            DropdownMenuItem(
                                text = { Text(text = "取消关联") },
                                onClick = {
                                    menuExpanded = false
                                    onUnlinkFromVaultLogin()
                                },
                            )
                        }
                        DropdownMenuItem(
                            text = { Text(text = "删除") },
                            leadingIcon = { Icon(imageVector = Icons.Filled.Delete, contentDescription = null) },
                            onClick = {
                                menuExpanded = false
                                onDelete()
                            },
                        )
                    }
                }
                if (hasCountdown) {
                    CountdownRing(
                        progress = progress,
                        remainingSeconds = remaining,
                    )
                } else {
                    HotpCounterBadge(counter = account.counter)
                }
            }
        }
    }
}

@Composable
private fun AccountAvatar(label: String) {
    val initial = label.trim().firstOrNull()?.uppercaseChar()?.toString() ?: "#"
    val color = remember(label) { accountAccentColor(label) }
    Box(
        modifier = Modifier
            .size(58.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(color),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = initial,
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = Color.White,
        )
    }
}

@Composable
private fun CountdownRing(
    progress: Float,
    remainingSeconds: Int,
    sizeDp: androidx.compose.ui.unit.Dp = 74.dp,
    strokeDp: androidx.compose.ui.unit.Dp = 8.dp,
    compact: Boolean = false,
) {
    val progressColor = when {
        remainingSeconds <= 7 -> AppAmber
        remainingSeconds <= 12 -> AppGreen
        else -> AppBlue
    }
    val trackColor = Color(0xFFE9EDF3)

    Box(
        modifier = Modifier.size(sizeDp),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val strokeWidth = strokeDp.toPx()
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
                style = if (compact) MaterialTheme.typography.labelMedium else MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = AppText,
            )
        }
    }
}

@Composable
private fun HotpCounterBadge(counter: Long) {
    Box(
        modifier = Modifier
            .size(74.dp)
            .clip(CircleShape)
            .background(AppAmber.copy(alpha = 0.12f))
            .border(width = 1.dp, color = AppAmber.copy(alpha = 0.35f), shape = CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = "HOTP",
                style = MaterialTheme.typography.labelSmall,
                color = AppAmber,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                text = counter.toString(),
                style = MaterialTheme.typography.titleMedium,
                color = AppText,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun AccountQrDialog(
    account: TotpAccount,
    onDismiss: () -> Unit,
) {
    val otpAuthUri = remember(account.id, account.updatedAtEpochSeconds, account.counter) {
        account.otpAuthUriViaRust()
    }
    val qrBitmap = remember(otpAuthUri) { createQrBitmap(otpAuthUri) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "账号二维码") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(
                        text = account.issuer,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = AppText,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = account.accountName,
                        style = MaterialTheme.typography.bodyMedium,
                        color = AppMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = Color.White,
                    border = BorderStroke(1.dp, AppBorder),
                    modifier = Modifier.align(Alignment.CenterHorizontally),
                ) {
                    Image(
                        bitmap = qrBitmap.asImageBitmap(),
                        contentDescription = "账号二维码",
                        modifier = Modifier
                            .size(260.dp)
                            .padding(14.dp),
                    )
                }
                Text(
                    text = "二维码包含完整 secret，其他验证器扫描后可导入该账号。只分享给可信设备或可信的人。",
                    style = MaterialTheme.typography.bodySmall,
                    color = AppAmber,
                )
            }
        },
        confirmButton = {
            Button(onClick = onDismiss) {
                Text(text = "关闭")
            }
        },
    )
}

@Composable
private fun EditAccountDialog(
    account: TotpAccount,
    onDismiss: () -> Unit,
    onUpdate: (TotpAccount) -> Unit,
) {
    var issuer by rememberSaveable(account.id) { mutableStateOf(account.issuer) }
    var accountName by rememberSaveable(account.id) { mutableStateOf(account.accountName) }
    var newSecret by remember(account.id) { mutableStateOf("") }
    var newSecretVisible by remember(account.id) { mutableStateOf(false) }
    var type by remember(account.id) { mutableStateOf(account.type) }
    var digits by rememberSaveable(account.id) { mutableStateOf(account.digits.toString()) }
    var period by rememberSaveable(account.id) { mutableStateOf(account.periodSeconds.toString()) }
    var counter by rememberSaveable(account.id) { mutableStateOf(account.counter.toString()) }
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
                    label = { Text(text = "新密钥（Base32，留空则不修改）") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    visualTransformation = if (newSecretVisible) {
                        VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    trailingIcon = {
                        TextButton(onClick = { newSecretVisible = !newSecretVisible }) {
                            Text(text = if (newSecretVisible) "隐藏" else "显示")
                        }
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OtpType.entries.forEach { option ->
                        FilterChip(
                            selected = type == option,
                            onClick = {
                                type = option
                                error = null
                            },
                            label = { Text(text = option.name) },
                        )
                    }
                }

                if (type != OtpType.STEAM) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TotpAlgorithm.entries.forEach { option ->
                            FilterChip(
                                selected = algorithm == option,
                                onClick = { algorithm = option },
                                label = { Text(text = option.name) },
                            )
                        }
                    }
                }

                if (type == OtpType.STEAM) {
                    Text(
                        text = "Steam Guard 使用 5 位字符码和 30 秒周期。",
                        style = MaterialTheme.typography.bodySmall,
                        color = AppMuted,
                    )
                } else {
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
                        if (type == OtpType.TOTP) {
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
                        } else {
                            OutlinedTextField(
                                value = counter,
                                onValueChange = {
                                    counter = it
                                    error = null
                                },
                                label = { Text(text = "计数器") },
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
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
                                type = type,
                                algorithm = algorithm,
                                digits = digits,
                                period = period,
                                counter = counter,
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
            Text(text = "确认将“${account.issuer} / ${account.accountName}”移入回收站？30 天内可以恢复。")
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
private fun PermanentlyDeleteAccountDialog(
    account: TotpAccount,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "彻底删除") },
        text = {
            Text(text = "确认彻底删除 ${account.issuer} / ${account.accountName}？此操作不能撤销。")
        },
        confirmButton = {
            Button(onClick = onConfirm) {
                Text(text = "彻底删除")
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
private fun WebDavConfigDialog(
    config: WebDavSyncConfig?,
    revealedSecrets: WebDavSyncSecrets?,
    onDismiss: () -> Unit,
    onRevealSecrets: () -> Unit,
    onSave: (
        externalUrl: String,
        internalUrl: String,
        username: String,
        password: String,
        syncPassword: String,
        allowUntrustedHttps: Boolean,
        enabled: Boolean,
    ) -> Unit,
) {
    var externalUrl by rememberSaveable(config?.updatedAtEpochSeconds) { mutableStateOf(config?.externalUrl.orEmpty()) }
    var internalUrl by rememberSaveable(config?.updatedAtEpochSeconds) { mutableStateOf(config?.internalUrl.orEmpty()) }
    var username by rememberSaveable(config?.updatedAtEpochSeconds) { mutableStateOf(config?.username.orEmpty()) }
    var password by remember(config?.updatedAtEpochSeconds) { mutableStateOf("") }
    var syncPassword by remember(config?.updatedAtEpochSeconds) { mutableStateOf("") }
    var allowUntrustedHttps by rememberSaveable(config?.updatedAtEpochSeconds) {
        mutableStateOf(config?.allowUntrustedHttps ?: false)
    }
    var enabled by rememberSaveable(config?.updatedAtEpochSeconds) {
        mutableStateOf(config?.enabled ?: true)
    }
    var error by rememberSaveable(config?.updatedAtEpochSeconds) { mutableStateOf<String?>(null) }
    val isEditing = config != null
    val areSecretsVisible = revealedSecrets != null

    LaunchedEffect(revealedSecrets) {
        if (revealedSecrets != null) {
            password = revealedSecrets.webDavPassword
            syncPassword = revealedSecrets.syncPassword
            error = null
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "WebDAV 同步") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 520.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "外网和内网地址至少填写一个；地址末尾不是 2fa 时会自动使用 2fa/ 目录。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = externalUrl,
                    onValueChange = {
                        externalUrl = it
                        error = null
                    },
                    label = { Text(text = "WebDAV 外网地址") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = internalUrl,
                    onValueChange = {
                        internalUrl = it
                        error = null
                    },
                    label = { Text(text = "WebDAV 内网地址") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = username,
                    onValueChange = {
                        username = it
                        error = null
                    },
                    label = { Text(text = "用户名") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = {
                        password = it
                        error = null
                    },
                    label = {
                        Text(
                            text = when {
                                areSecretsVisible -> "WebDAV 密码"
                                isEditing -> "WebDAV 密码（留空保留）"
                                else -> "WebDAV 密码"
                            },
                        )
                    },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    visualTransformation = if (areSecretsVisible) VisualTransformation.None else PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = syncPassword,
                    onValueChange = {
                        syncPassword = it
                        error = null
                    },
                    label = {
                        Text(
                            text = when {
                                areSecretsVisible -> "同步加密密码"
                                isEditing -> "同步加密密码（留空保留）"
                                else -> "同步加密密码"
                            },
                        )
                    },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    visualTransformation = if (areSecretsVisible) VisualTransformation.None else PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (isEditing) {
                    OutlinedButton(
                        onClick = onRevealSecrets,
                        shape = RoundedCornerShape(24.dp),
                        border = BorderStroke(1.dp, AppBorder),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AppBlue),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = if (areSecretsVisible) "已显示已保存密码" else "验证后查看已保存密码")
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "允许不受信任 HTTPS 证书",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = AppText,
                        )
                        Text(
                            text = "对内网和外网 WebDAV 地址都生效；开启后会跳过证书链和主机名校验。",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                    Switch(
                        checked = allowUntrustedHttps,
                        onCheckedChange = {
                            allowUntrustedHttps = it
                            error = null
                        },
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text(
                        text = "启用 WebDAV 同步",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = AppText,
                        modifier = Modifier.weight(1f),
                    )
                    Switch(
                        checked = enabled,
                        onCheckedChange = { enabled = it },
                    )
                }
                Text(
                    text = "自动同步只上传加密快照；内网明文备份需手动确认。",
                    style = MaterialTheme.typography.bodySmall,
                    color = AppMuted,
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
                    if (externalUrl.isBlank() && internalUrl.isBlank()) {
                        error = "WebDAV 外网地址和内网地址至少填写一个。"
                    } else if (username.isBlank()) {
                        error = "WebDAV 用户名不能为空。"
                    } else if (!isEditing && password.isBlank()) {
                        error = "WebDAV 密码不能为空。"
                    } else if ((!isEditing || syncPassword.isNotEmpty()) && syncPassword.toByteArray(Charsets.UTF_8).size < 8) {
                        error = "同步加密密码至少需要 8 个 UTF-8 字节。"
                    } else {
                        onSave(externalUrl, internalUrl, username, password, syncPassword, allowUntrustedHttps, enabled)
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
private fun PlaintextWebDavBackupConfirmDialog(
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "内网明文备份") },
        text = {
            Text(
                text = "明文备份会暴露所有 2FA 密钥和账号密码，任何能读取该目录的人都可以生成验证码或查看密码。是否继续？",
                style = MaterialTheme.typography.bodyMedium,
            )
        },
        confirmButton = {
            Button(onClick = onConfirm) {
                Text(text = "继续备份")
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
private fun PlaintextWebDavRestoreFolderDialog(
    folders: List<WebDavPlaintextBackupFolder>,
    onDismiss: () -> Unit,
    onSelect: (WebDavPlaintextBackupFolder) -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "选择明文备份目录") },
        text = {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 360.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(folders, key = { folder -> folder.url }) { folder ->
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onSelect(folder) },
                        shape = RoundedCornerShape(16.dp),
                        color = Color.White,
                        border = BorderStroke(1.dp, AppBorder),
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                text = folder.name,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = AppText,
                            )
                            Text(
                                text = folder.url,
                                style = MaterialTheme.typography.bodySmall,
                                color = AppMuted,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(text = "取消")
            }
        },
    )
}

@Composable
private fun PlaintextWebDavRestoreConfirmDialog(
    folder: WebDavPlaintextBackupFolder,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "覆盖恢复本机数据") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "将从“${folder.name}”恢复明文备份，并覆盖本机全部验证码、密码库、回收站和删除同步记录。",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(
                    text = "WebDAV 配置会保留。此操作不能撤销，请确认已经选中正确目录。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
        },
        confirmButton = {
            Button(
                onClick = onConfirm,
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
            ) {
                Text(text = "覆盖恢复")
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
private fun DuplicateSecretDialog(
    duplicateCount: Int,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "密钥已存在") },
        text = {
            Text(
                text = if (duplicateCount <= 1) {
                    "此密钥已存在，是否覆盖？"
                } else {
                    "检测到 $duplicateCount 个已存在的密钥，是否覆盖？"
                },
            )
        },
        confirmButton = {
            Button(onClick = onConfirm) {
                Text(text = "覆盖")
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
private fun DuplicateVaultLoginDialog(
    duplicateLogin: VaultLogin,
    onDismiss: () -> Unit,
    onAddAnyway: () -> Unit,
    onOverwrite: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "账号已存在") },
        text = {
            Text(
                text = "“${duplicateLogin.title} / ${duplicateLogin.username}”已存在。请选择新增一条记录，或用当前填写的内容覆盖已有账号。",
            )
        },
        confirmButton = {
            Button(onClick = onOverwrite) {
                Text(text = "覆盖")
            }
        },
        dismissButton = {
            TextButton(onClick = onAddAnyway) {
                Text(text = "新增")
            }
        },
    )
}

@Composable
private fun BackupPasswordDialog(
    action: BackupAction,
    isWorking: Boolean,
    previewError: String?,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var password by remember(action.name) { mutableStateOf("") }
    var error by remember(action, previewError) { mutableStateOf(previewError) }
    val title = when (action) {
        BackupAction.Export -> "导出备份"
        BackupAction.ImportEncrypted -> "导入加密备份"
    }
    val message = when (action) {
        BackupAction.Export -> "输入密码可加密备份，至少需要 8 个 UTF-8 字节。留空将导出明文。"
        BackupAction.ImportEncrypted -> "检测到加密备份，请输入创建备份时设置的密码。"
    }
    val confirmText = when (action) {
        BackupAction.Export -> if (password.isEmpty()) "确认明文导出" else "加密导出"
        BackupAction.ImportEncrypted -> if (isWorking) "正在解密…" else "查看预览"
    }

    AlertDialog(
        onDismissRequest = { if (!isWorking) onDismiss() },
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
                    enabled = !isWorking,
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
                if (action == BackupAction.Export && password.isEmpty()) {
                    Text(
                        text = "明文文件包含全部验证码密钥和登录密码，任何人拿到文件都能查看。",
                        style = MaterialTheme.typography.bodySmall,
                        color = AppAmber,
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
                enabled = !isWorking,
                onClick = {
                    if (action == BackupAction.Export && password.isNotEmpty() && password.isBlank()) {
                        error = "备份密码不能只有空白字符。"
                    } else if ((action == BackupAction.ImportEncrypted || password.isNotEmpty()) &&
                        password.toByteArray(Charsets.UTF_8).size < 8) {
                        error = "备份密码至少需要 8 个 UTF-8 字节。"
                    } else {
                        onConfirm(password)
                    }
                },
            ) {
                Text(text = confirmText)
            }
        },
        dismissButton = {
            TextButton(enabled = !isWorking, onClick = onDismiss) {
                Text(text = "取消")
            }
        },
    )
}

@Composable
private fun LocalBackupImportPreviewDialog(
    preview: LocalBackupImportPreview,
    recoveringUnreadableData: Boolean = false,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "确认导入备份") },
        text = {
            Text(
                text = "备份包含 ${preview.otpCount} 个验证码账号、${preview.vaultGroupCount} 个密码分组和 ${preview.vaultLoginCount} 个密码账号。" +
                    if (recoveringUnreadableData) {
                        "当前本地数据无法读取。确认后将先保留原始数据库记录，再用完整备份覆盖恢复；备份外的内容不会进入新数据。"
                    } else {
                        "重复内容会在下一步单独确认。"
                    },
            )
        },
        confirmButton = {
            Button(onClick = onConfirm) {
                Text(text = if (recoveringUnreadableData) "确认覆盖恢复" else "确认导入")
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
private fun AddVaultGroupDialog(
    onDismiss: () -> Unit,
    onAdd: (name: String, firstUrl: String?) -> Unit,
) {
    var name by rememberSaveable { mutableStateOf("") }
    var url by rememberSaveable { mutableStateOf("") }
    var error by rememberSaveable { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "新建分组") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    value = name,
                    onValueChange = {
                        name = it
                        error = null
                    },
                    label = { Text(text = "分组名称") },
                    placeholder = { Text(text = "Apple ID / Google") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = url,
                    onValueChange = {
                        url = it
                        error = null
                    },
                    label = { Text(text = "网站地址（可选）") },
                    placeholder = { Text(text = "https://accounts.google.com") },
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
                    if (name.trim().isEmpty()) {
                        error = "分组名称不能为空。"
                    } else {
                        onAdd(name, url.takeIf { value -> value.trim().isNotEmpty() })
                    }
                },
            ) {
                Text(text = "创建")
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
private fun VaultUrlDialog(
    group: VaultGroup,
    original: VaultGroupUrl?,
    saving: Boolean,
    onDismiss: () -> Unit,
    onSave: (label: String, url: String) -> Unit,
) {
    var label by remember(group.id, original) { mutableStateOf(original?.label ?: group.name) }
    var url by remember(group.id, original) { mutableStateOf(original?.url.orEmpty()) }
    var error by remember(group.id, original) { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = if (original == null) "添加网站" else "编辑网站") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    value = label,
                    onValueChange = {
                        label = it
                        error = null
                    },
                    label = { Text(text = "名称") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = url,
                    onValueChange = {
                        url = it
                        error = null
                    },
                    label = { Text(text = "URL") },
                    placeholder = { Text(text = "https://example.com") },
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
                    if (url.trim().isEmpty()) {
                        error = "网站地址不能为空。"
                    } else {
                        onSave(label, url)
                    }
                },
                enabled = !saving,
            ) {
                Text(text = if (original == null) "添加" else "保存")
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
private fun AddVaultLoginDialog(
    group: VaultGroup,
    otpAccounts: List<TotpAccount>,
    onDismiss: () -> Unit,
    onAdd: (title: String, username: String, password: String, notes: String, otpAccountIds: List<String>) -> Unit,
) {
    var title by rememberSaveable(group.id) { mutableStateOf("") }
    var username by rememberSaveable(group.id) { mutableStateOf("") }
    var password by remember(group.id) { mutableStateOf("") }
    var notes by remember(group.id) { mutableStateOf("") }
    var selectedOtpAccountIds by rememberSaveable(group.id) { mutableStateOf(emptyList<String>()) }
    var error by rememberSaveable(group.id) { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "添加账号密码") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = group.name,
                    style = MaterialTheme.typography.bodyMedium,
                    color = AppMuted,
                )
                OutlinedTextField(
                    value = title,
                    onValueChange = {
                        title = it
                        error = null
                    },
                    label = { Text(text = "账号名称") },
                    placeholder = { Text(text = "主账号 / 工作账号") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = username,
                    onValueChange = {
                        username = it
                        error = null
                    },
                    label = { Text(text = "用户名") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = {
                        password = it
                        error = null
                    },
                    label = { Text(text = "密码") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it },
                    label = { Text(text = "备注（可选）") },
                    minLines = 2,
                    modifier = Modifier.fillMaxWidth(),
                )

                if (otpAccounts.isNotEmpty()) {
                    Text(
                        text = "关联已有 2FA（可选，单选）",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = AppText,
                    )
                    otpAccounts.forEach { account ->
                        val selected = account.id in selectedOtpAccountIds
                        FilterChip(
                            selected = selected,
                            onClick = {
                                selectedOtpAccountIds = if (selected) {
                                    emptyList()
                                } else {
                                    listOf(account.id)
                                }
                            },
                            label = {
                                Text(
                                    text = "${account.issuer} / ${account.accountName}",
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            },
                        )
                    }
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
                    when {
                        title.trim().isEmpty() -> error = "账号名称不能为空。"
                        username.trim().isEmpty() -> error = "用户名不能为空。"
                        password.isEmpty() -> error = "密码不能为空。"
                        else -> onAdd(title, username, password, notes, selectedOtpAccountIds)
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

@Composable
private fun ViewVaultLoginDialog(
    login: VaultLogin,
    linkedAccounts: List<TotpAccount>,
    nowSeconds: Long,
    onDismiss: () -> Unit,
) {
    var showPassword by remember(login.id) { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "查看账号") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                VaultReadOnlyField(label = "账号名称", value = login.title)
                VaultReadOnlyField(label = "用户名", value = login.username)
                VaultPasswordField(
                    password = login.password,
                    showPassword = showPassword,
                    onToggle = { showPassword = !showPassword },
                    readOnly = true,
                )
                if (linkedAccounts.isNotEmpty()) {
                    Text(
                        text = "关联 2FA",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = AppText,
                    )
                    linkedAccounts.forEach { account ->
                        LinkedOtpCodePreview(account = account, nowSeconds = nowSeconds)
                    }
                }
                if (login.notes.isNotBlank()) {
                    VaultReadOnlyField(label = "备注", value = login.notes)
                }
            }
        },
        confirmButton = {
            Button(onClick = onDismiss) {
                Text(text = "完成")
            }
        },
    )
}

@Composable
private fun LinkedOtpCodePreview(
    account: TotpAccount,
    nowSeconds: Long,
) {
    val code = account.currentCodeViaRust(nowSeconds)
    val hasCountdown = account.type == OtpType.TOTP || account.type == OtpType.STEAM
    val remaining = if (hasCountdown) account.secondsRemainingViaRust(nowSeconds) else 0
    val progress = if (hasCountdown) {
        remaining.toFloat() / account.periodSeconds.toFloat()
    } else {
        1f
    }

    Surface(
        shape = RoundedCornerShape(8.dp),
        color = AppBackground,
        border = BorderStroke(1.dp, AppBorder),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Text(
                    text = "${account.issuer} / ${account.accountName}",
                    style = MaterialTheme.typography.bodySmall,
                    color = AppMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = formatCode(code),
                    style = MaterialTheme.typography.titleLarge.copy(letterSpacing = 1.sp),
                    fontWeight = FontWeight.Bold,
                    color = AppBlue,
                    maxLines = 1,
                )
            }
            if (hasCountdown) {
                CountdownRing(
                    progress = progress,
                    remainingSeconds = remaining,
                    sizeDp = 42.dp,
                    strokeDp = 5.dp,
                    compact = true,
                )
            } else {
                Text(
                    text = "HOTP",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = AppAmber,
                )
            }
        }
    }
}

@Composable
private fun EditVaultLoginDialog(
    login: VaultLogin,
    otpAccounts: List<TotpAccount>,
    onDismiss: () -> Unit,
    onUpdate: (title: String, username: String, password: String, notes: String, otpAccountIds: List<String>) -> Unit,
) {
    var title by rememberSaveable(login.id) { mutableStateOf(login.title) }
    var username by rememberSaveable(login.id) { mutableStateOf(login.username) }
    var password by remember(login.id) { mutableStateOf(login.password) }
    var showPassword by remember(login.id) { mutableStateOf(false) }
    var notes by remember(login.id) { mutableStateOf(login.notes) }
    var selectedOtpAccountIds by rememberSaveable(login.id) { mutableStateOf(login.linkedOtpAccountIds) }
    var error by rememberSaveable(login.id) { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "编辑账号") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                OutlinedTextField(
                    value = title,
                    onValueChange = {
                        title = it
                        error = null
                    },
                    label = { Text(text = "账号名称") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = username,
                    onValueChange = {
                        username = it
                        error = null
                    },
                    label = { Text(text = "用户名") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                VaultPasswordField(
                    password = password,
                    showPassword = showPassword,
                    onToggle = { showPassword = !showPassword },
                    onPasswordChange = {
                        password = it
                        error = null
                    },
                    readOnly = !showPassword,
                )
                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it },
                    label = { Text(text = "备注（可选）") },
                    minLines = 2,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (otpAccounts.isNotEmpty()) {
                    Text(
                        text = "关联已有 2FA（单选）",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = AppText,
                    )
                    otpAccounts.forEach { account ->
                        val selected = account.id in selectedOtpAccountIds
                        FilterChip(
                            selected = selected,
                            onClick = {
                                selectedOtpAccountIds = if (selected) {
                                    emptyList()
                                } else {
                                    listOf(account.id)
                                }
                            },
                            label = {
                                Text(
                                    text = "${account.issuer} / ${account.accountName}",
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            },
                        )
                    }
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
                    when {
                        title.trim().isEmpty() -> error = "账号名称不能为空。"
                        username.trim().isEmpty() -> error = "用户名不能为空。"
                        password.isEmpty() -> error = "密码不能为空。"
                        else -> onUpdate(title, username, password, notes, selectedOtpAccountIds)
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
private fun DeleteVaultLoginDialog(
    login: VaultLogin,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "删除账号") },
        text = {
            Text(text = "确认将“${login.title}”移入回收站？密码不会在这里明文展示，30 天内可以恢复。")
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
private fun DeleteVaultGroupDialog(
    group: VaultGroup,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    val hasLogins = group.totalLoginCount > 0
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "删除分组") },
        text = {
            Text(
                text = if (hasLogins) {
                    "“${group.name}”共有 ${group.totalLoginCount} 个账号密码（含回收站）。分组和 ${group.urlCount} 个网站地址将移入回收站并同步到 WebDAV。删除前需要验证身份，30 天内可以恢复。"
                } else {
                    "确认将空分组“${group.name}”移入回收站？将同时隐藏 ${group.urlCount} 个网站地址，并同步到 WebDAV。"
                },
            )
        },
        confirmButton = {
            Button(onClick = onConfirm) {
                Text(text = if (hasLogins) "验证并移入回收站" else "移入回收站")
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
private fun PermanentlyDeleteVaultGroupDialog(
    group: VaultGroup,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "彻底删除分组") },
        text = {
            Text(text = "确认彻底删除“${group.name}”？将同时删除 ${group.urlCount} 个网站地址和 ${group.totalLoginCount} 个账号密码，此操作不能撤销。")
        },
        confirmButton = {
            Button(onClick = onConfirm) {
                Text(text = "彻底删除")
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
private fun PermanentlyDeleteVaultLoginDialog(
    login: VaultLogin,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "彻底删除") },
        text = {
            Text(text = "确认彻底删除“${login.title}”？密码不会在这里明文展示，此操作不能撤销。")
        },
        confirmButton = {
            Button(onClick = onConfirm) {
                Text(text = "彻底删除")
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
private fun VaultReadOnlyField(
    label: String,
    value: String,
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = AppMuted,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            color = AppText,
        )
    }
}

@Composable
private fun VaultPasswordField(
    password: String,
    showPassword: Boolean,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier,
    onPasswordChange: (String) -> Unit = {},
    readOnly: Boolean = false,
) {
    OutlinedTextField(
        value = if (showPassword) password else "******",
        onValueChange = { value ->
            if (!readOnly) {
                onPasswordChange(value)
            }
        },
        label = { Text(text = "密码") },
        readOnly = readOnly,
        singleLine = true,
        trailingIcon = {
            IconButton(onClick = onToggle) {
                Icon(
                    painter = painterResource(
                        id = if (showPassword) R.drawable.ic_visibility_off else R.drawable.ic_visibility,
                    ),
                    contentDescription = if (showPassword) "隐藏密码" else "查看密码",
                    tint = AppMuted,
                )
            }
        },
        modifier = modifier.fillMaxWidth(),
    )
}

@Composable
private fun LinkOtpToVaultLoginDialog(
    account: TotpAccount,
    logins: List<VaultLogin>,
    groups: List<VaultGroup>,
    onDismiss: () -> Unit,
    onLink: (VaultLogin) -> Unit,
) {
    val groupsById = groups.associateBy { group -> group.id }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = "关联到账号") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "${account.issuer} / ${account.accountName}",
                    style = MaterialTheme.typography.bodyMedium,
                    color = AppMuted,
                )
                if (logins.isEmpty()) {
                    Text(
                        text = "没有可关联的账号。请先在账号页创建账号，或取消其他账号的验证码关联。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = AppMuted,
                    )
                } else {
                    logins.forEach { login ->
                        OutlinedButton(
                            onClick = { onLink(login) },
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.dp, AppBorder),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AppText),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth(),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Text(
                                    text = login.title,
                                    style = MaterialTheme.typography.bodyLarge,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = "${groupsById[login.groupId]?.name ?: "账号"} · ${login.username}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = AppMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(text = "关闭")
            }
        },
    )
}

@Composable
private fun AddAccountDialog(
    onDismiss: () -> Unit,
    onScan: () -> Unit,
    onAdd: (List<TotpAccount>) -> Unit,
) {
    var uri by remember { mutableStateOf("") }
    var issuer by rememberSaveable { mutableStateOf("") }
    var accountName by rememberSaveable { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    var secretVisible by remember { mutableStateOf(false) }
    var type by remember { mutableStateOf(OtpType.TOTP) }
    var digits by rememberSaveable { mutableStateOf("6") }
    var period by rememberSaveable { mutableStateOf("30") }
    var counter by rememberSaveable { mutableStateOf("0") }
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
                    label = { Text(text = "otpauth:// 或迁移链接（可选）") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    visualTransformation = PasswordVisualTransformation(),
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
                    label = { Text(text = "密钥（Base32）") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    visualTransformation = if (secretVisible) {
                        VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    trailingIcon = {
                        TextButton(onClick = { secretVisible = !secretVisible }) {
                            Text(text = if (secretVisible) "隐藏" else "显示")
                        }
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OtpType.entries.forEach { option ->
                        FilterChip(
                            selected = type == option,
                            onClick = {
                                type = option
                                error = null
                            },
                            label = { Text(text = option.name) },
                        )
                    }
                }

                if (type != OtpType.STEAM) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TotpAlgorithm.entries.forEach { option ->
                            FilterChip(
                                selected = algorithm == option,
                                onClick = { algorithm = option },
                                label = { Text(text = option.name) },
                            )
                        }
                    }
                }

                if (type == OtpType.STEAM) {
                    Text(
                        text = "Steam Guard 使用 5 位字符码和 30 秒周期。",
                        style = MaterialTheme.typography.bodySmall,
                        color = AppMuted,
                    )
                } else {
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
                        if (type == OtpType.TOTP) {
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
                        } else {
                            OutlinedTextField(
                                value = counter,
                                onValueChange = {
                                    counter = it
                                    error = null
                                },
                                label = { Text(text = "计数器") },
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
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
                                parseOtpImportViaRust(uri)
                            } else {
                                listOf(
                                    createManualAccount(
                                        issuer = issuer,
                                        accountName = accountName,
                                        secret = secret,
                                        type = type,
                                        algorithm = algorithm,
                                        digits = digits,
                                        period = period,
                                        counter = counter,
                                    ),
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
    type: OtpType,
    algorithm: TotpAlgorithm,
    digits: String,
    period: String,
    counter: String,
): TotpAccount {
    val parsedDigits = if (type == OtpType.STEAM) 5 else digits.toIntOrNull()
        ?: throw IllegalArgumentException("位数必须是数字。")
    val parsedPeriod = if (type == OtpType.TOTP) {
        period.toIntOrNull() ?: throw IllegalArgumentException("周期必须是数字。")
    } else {
        30
    }
    val parsedCounter = if (type == OtpType.HOTP) {
        counter.toLongOrNull() ?: throw IllegalArgumentException("计数器必须是数字。")
    } else {
        0
    }

    return TotpAccount(
        issuer = issuer.trim(),
        accountName = accountName.trim(),
        secret = Base32.decode(secret),
        type = type,
        algorithm = if (type == OtpType.STEAM) TotpAlgorithm.SHA1 else algorithm,
        digits = parsedDigits,
        periodSeconds = parsedPeriod,
        counter = parsedCounter,
    )
}

private fun createUpdatedAccount(
    account: TotpAccount,
    issuer: String,
    accountName: String,
    newSecret: String,
    type: OtpType,
    algorithm: TotpAlgorithm,
    digits: String,
    period: String,
    counter: String,
): TotpAccount {
    val parsedDigits = if (type == OtpType.STEAM) 5 else digits.toIntOrNull()
        ?: throw IllegalArgumentException("位数必须是数字。")
    val parsedPeriod = if (type == OtpType.TOTP) {
        period.toIntOrNull() ?: throw IllegalArgumentException("周期必须是数字。")
    } else {
        30
    }
    val parsedCounter = if (type == OtpType.HOTP) {
        counter.toLongOrNull() ?: throw IllegalArgumentException("计数器必须是数字。")
    } else {
        0
    }
    val secret = if (newSecret.isBlank()) {
        account.secret
    } else {
        Base32.decode(newSecret)
    }

    return account.copy(
        issuer = issuer.trim(),
        accountName = accountName.trim(),
        secret = secret,
        type = type,
        algorithm = if (type == OtpType.STEAM) TotpAlgorithm.SHA1 else algorithm,
        digits = parsedDigits,
        periodSeconds = parsedPeriod,
        counter = parsedCounter,
        updatedAtEpochSeconds = currentEpochSeconds(),
    )
}

private fun OtpAuthUriParseException.toUserMessage(): String =
    when (error) {
        OtpAuthUriError.INVALID_URI -> "URI 格式不合法。"
        OtpAuthUriError.INVALID_SCHEME -> "只支持 otpauth:// URI。"
        OtpAuthUriError.UNSUPPORTED_TYPE -> "当前只支持 TOTP、HOTP 和 Steam。"
        OtpAuthUriError.MISSING_SECRET -> "URI 缺少 secret 参数。"
        OtpAuthUriError.INVALID_SECRET -> "secret 不是合法的 Base32。"
        OtpAuthUriError.MISSING_ISSUER -> "缺少 issuer。"
        OtpAuthUriError.MISSING_ACCOUNT -> "缺少账号 label。"
        OtpAuthUriError.UNSUPPORTED_ALGORITHM -> "只支持 SHA1、SHA256、SHA512。"
        OtpAuthUriError.INVALID_DIGITS -> "TOTP/HOTP 位数只支持 6、7、8；Steam 只支持 5。"
        OtpAuthUriError.INVALID_PERIOD -> "周期不能小于 10 秒。"
        OtpAuthUriError.MISSING_COUNTER -> "HOTP URI 缺少 counter 参数。"
        OtpAuthUriError.INVALID_COUNTER -> "HOTP counter 必须是非负整数。"
    }

private fun formatCode(code: String): String =
    if (code.all { char -> char.isDigit() }) {
        code.chunked(if (code.length == 8) 4 else 3).joinToString(" ")
    } else {
        code
    }

private fun copyCode(context: Context, account: TotpAccount, code: String) {
    val copied = SensitiveClipboard.copy(context, "2FA 验证码", code)
    Toast.makeText(context, if (copied) "已复制验证码" else "复制失败，请重试。", Toast.LENGTH_SHORT).show()
}

private fun TotpAccount.currentCodeViaRust(unixTimeSeconds: Long): String =
    RustOtpCore.currentCodeOrNull(this, unixTimeSeconds) ?: currentCode(unixTimeSeconds)

private fun TotpAccount.secondsRemainingViaRust(unixTimeSeconds: Long): Int =
    RustOtpCore.secondsRemainingOrNull(this, unixTimeSeconds) ?: secondsRemaining(unixTimeSeconds)

private fun TotpAccount.otpAuthUriViaRust(): String =
    RustOtpCore.formatOtpAuthUriOrNull(this) ?: OtpAuthUriFormatter.format(this)

private fun parseOtpImportViaRust(value: String): List<TotpAccount> =
    RustOtpCore.parseOtpImportOrNull(value) ?: OtpAuthImportParser.parse(value)

private fun copyPassword(context: Context, login: VaultLogin) {
    val copied = SensitiveClipboard.copy(context, "2FA 密码", login.password)
    Toast.makeText(context, if (copied) "已复制密码" else "复制失败，请重试。", Toast.LENGTH_SHORT).show()
}

// 系统可能禁止后台读取剪贴板。仅记住本次复制的随机标识和期限，回到前台后可补做过期清理。
internal object SensitiveClipboard {
    private const val OWNER_KEY = "com.liaofl.twofa.clip"
    private var owner: String? = null
    private var expiresAt = 0L

    fun copy(context: Context, label: String, text: String): Boolean {
        val app = context.applicationContext
        val clipboard = app.getSystemService(ClipboardManager::class.java) ?: return false
        val token = UUID.randomUUID().toString()
        val clip = ClipData.newPlainText(label, text)
        clip.description.extras = PersistableBundle().apply {
            putBoolean("android.content.extra.IS_SENSITIVE", true)
            putString(OWNER_KEY, token)
        }
        try {
            clipboard.setPrimaryClip(clip)
        } catch (_: SecurityException) {
            return false
        }
        owner = token
        expiresAt = SystemClock.elapsedRealtime() + 30_000
        Handler(Looper.getMainLooper()).postDelayed({ clearExpired(app) }, 30_000)
        return true
    }

    fun clearExpired(context: Context) {
        val token = owner ?: return
        if (SystemClock.elapsedRealtime() < expiresAt) return
        val clipboard = context.getSystemService(ClipboardManager::class.java) ?: return
        try {
            val description = clipboard.primaryClipDescription ?: return
            // 即使其他应用复制了相同文本，也不能清掉用户的新内容。
            if (description.extras?.getString(OWNER_KEY) == token) clipboard.clearPrimaryClip()
            owner = null
        } catch (_: SecurityException) {
            // 部分系统只允许有焦点的应用访问，保留标记供下次恢复时复查。
        }
    }
}

private fun copyText(context: Context, label: String, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    clipboard.setPrimaryClip(ClipData.newPlainText(label, text))
}

private fun List<SyncOutboxItem>.toClipboardText(): String =
    joinToString(separator = "\n\n") { item ->
        buildString {
            appendLine("操作：${item.operationLabel}")
            appendLine("状态：${item.status.toSyncStatusText()}")
            appendLine("尝试次数：${item.attempts}")
            appendLine("更新时间：${formatEpochSeconds(item.updatedAtEpochSeconds)}")
            item.entityType?.let { value -> appendLine("对象类型：$value") }
            item.entityId?.let { value -> appendLine("对象 ID：$value") }
            item.lastError?.takeIf { value -> value.isNotBlank() }?.let { error ->
                appendLine("错误：$error")
            }
        }.trimEnd()
    }

private suspend fun SnackbarHostState.showLatestSnackbar(message: String) {
    currentSnackbarData?.dismiss()
    showSnackbar(message)
}

private fun openUrlInBrowserChooser(context: Context, rawUrl: String) {
    val normalizedUrl = rawUrl.trim().let { value ->
        if (value.startsWith("http://", ignoreCase = true) || value.startsWith("https://", ignoreCase = true)) {
            value
        } else {
            "https://$value"
        }
    }
    val uri = Uri.parse(normalizedUrl)
    val baseIntent = Intent(Intent.ACTION_VIEW, uri).apply {
        addCategory(Intent.CATEGORY_BROWSABLE)
    }
    // 系统选择器可列出能处理网址的应用，无需查询已安装应用。
    context.startActivity(Intent.createChooser(baseIntent, "选择浏览器"))
}

private suspend fun importOrFindOtpIds(
    repository: TotpAccountRepository,
    importedAccounts: List<TotpAccount>,
): List<String> =
    importedAccounts.map { account ->
        repository.findActiveAccountBySecret(account.secret)?.id
            ?: run {
                repository.importAccounts(listOf(account))
                account.id
            }
    }.distinct()

private fun createQrBitmap(text: String, sizePx: Int = QrImageSizePx): Bitmap {
    val hints = EnumMap<EncodeHintType, Any>(EncodeHintType::class.java).apply {
        put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M)
        put(EncodeHintType.MARGIN, 2)
    }
    val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
    val pixels = IntArray(matrix.width * matrix.height)
    for (y in 0 until matrix.height) {
        val offset = y * matrix.width
        for (x in 0 until matrix.width) {
            pixels[offset + x] = if (matrix[x, y]) AndroidColor.BLACK else AndroidColor.WHITE
        }
    }

    return Bitmap.createBitmap(matrix.width, matrix.height, Bitmap.Config.ARGB_8888).apply {
        setPixels(pixels, 0, matrix.width, 0, 0, matrix.width, matrix.height)
    }
}

private fun DuplicateOtpSecretException.toPendingImport(): PendingDuplicateImport =
    PendingDuplicateImport(
        importedAccounts = importedAccounts,
        duplicateCount = duplicateCount,
    )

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

private tailrec fun Context.findActivity(): Activity? =
    when (this) {
        is Activity -> this
        is ContextWrapper -> baseContext.findActivity()
        else -> null
    }

private fun Context.isDeviceSecure(): Boolean {
    val keyguardManager = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
    return keyguardManager.isDeviceSecure
}

@Suppress("DEPRECATION")
private fun Activity.authenticateForAppUnlock(
    onSuccess: () -> Unit,
    onError: (String) -> Unit,
    onFailure: () -> Unit,
): CancellationSignal = authenticateForSensitiveAction(
        title = "解锁 2FA",
        subtitle = "验证身份后显示验证码",
        description = "使用指纹、人脸或设备锁屏密码。",
        onSuccess = onSuccess,
        onError = onError,
        onFailure = onFailure,
    )

@Suppress("DEPRECATION")
private fun Activity.authenticateForSensitiveAction(
    title: String,
    subtitle: String,
    description: String,
    onSuccess: () -> Unit,
    onError: (String) -> Unit,
    onFailure: () -> Unit,
): CancellationSignal {
    val signal = CancellationSignal()
    try {
        val builder = BiometricPrompt.Builder(this)
            .setTitle(title)
            .setSubtitle(subtitle)
            .setDescription(description)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // Some OEM face unlock implementations are exposed as weak biometrics to Android apps.
            builder.setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_WEAK or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL,
            )
        } else {
            builder.setDeviceCredentialAllowed(true)
        }

        builder.build().authenticate(
            signal,
            mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (!signal.isCanceled) onSuccess()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    val message = errString.toString().ifBlank { "解锁未完成。" }
                    if (!signal.isCanceled) onError(message)
                }

                override fun onAuthenticationFailed() {
                    if (!signal.isCanceled) onFailure()
                }
            },
        )
    } catch (error: RuntimeException) {
        onError(error.localizedMessage ?: "无法启动系统解锁。")
    }
    return signal
}

@Suppress("DEPRECATION")
private fun Context.appVersionName(): String =
    packageManager.getPackageInfo(packageName, 0).versionName ?: "0.1.0"

private fun currentEpochSeconds(): Long =
    System.currentTimeMillis() / 1000

private fun formatEpochSeconds(epochSeconds: Long): String =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")
        .format(Instant.ofEpochSecond(epochSeconds).atZone(ZoneId.systemDefault()))

private fun String.toSyncStatusText(): String =
    when (this) {
        "PENDING" -> "待同步"
        "EXPIRED" -> "已放弃"
        else -> this
    }

private fun WebDavConflictItem.defaultChoiceHint(): String {
    val choice = when (defaultChoice) {
        WebDavConflictChoice.LOCAL -> "本地"
        WebDavConflictChoice.REMOTE -> "远端"
    }
    val localTime = localUpdatedAtEpochSeconds?.let(::formatEpochSeconds) ?: "无"
    val remoteTime = remoteUpdatedAtEpochSeconds?.let(::formatEpochSeconds) ?: "无"
    return "默认：$choice · 本地更新时间：$localTime · 远端更新时间：$remoteTime"
}

private fun accountAccentColor(label: String): Color {
    val palette = listOf(
        Color(0xFF2563EB),
        Color(0xFF111827),
        Color(0xFF16A34A),
        Color(0xFF7C3AED),
        Color(0xFFDC2626),
        Color(0xFF0891B2),
    )
    val index = ((label.hashCode().toLong() and 0x7fffffffL) % palette.size).toInt()
    return palette[index]
}

private fun List<VaultLogin>.findDuplicateVaultLogin(
    title: String,
    username: String,
): VaultLogin? {
    val normalizedTitle = title.trim()
    val normalizedUsername = username.trim()
    return firstOrNull { login ->
        login.title.equals(normalizedTitle, ignoreCase = true) &&
            login.username.equals(normalizedUsername, ignoreCase = true)
    }
}

private fun VaultLogin.matchesVaultLoginQuery(query: String): Boolean =
    title.contains(query, ignoreCase = true) ||
        username.contains(query, ignoreCase = true) ||
        notes.contains(query, ignoreCase = true)

private val AppAmber = Color(0xFFE9A100)
private val AppBackground = Color(0xFFF7F9FC)
private val AppBlue = Color(0xFF1E6BFF)
private val AppBorder = Color(0xFFDCE3ED)
private val AppGreen = Color(0xFF21A453)
private val AppMuted = Color(0xFF667085)
private val AppText = Color(0xFF101828)
private const val QrImageSizePx = 768

private data class PendingDuplicateImport(
    val importedAccounts: List<TotpAccount>,
    val duplicateCount: Int,
)

private data class PendingLocalBackupImport(
    val text: String,
    val password: String?,
    val preview: LocalBackupImportPreview,
)

private data class PendingVaultLoginAdd(
    val groupId: String,
    val title: String,
    val username: String,
    val password: String,
    val notes: String,
    val linkedOtpAccountIds: List<String>,
    val duplicateLogin: VaultLogin,
)

private enum class BackupAction {
    Export,
    ImportEncrypted,
}

private enum class HomeTab {
    Accounts,
    Codes,
    Settings,
}

private enum class SettingsPage {
    Main,
    Trash,
}

@Composable
private fun LocalBackupConflictDialog(
    conflict: LocalBackupConflictException,
    busy: Boolean,
    onDismiss: () -> Unit,
    onConfirm: (Map<String, String>) -> Unit,
) {
    var choices by remember(conflict) { mutableStateOf(conflict.conflicts.associate { it.key to (conflict.choices[it.key] ?: "LOCAL") }) }
    AlertDialog(onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("本地备份合并确认") },
        text = {
            Column(Modifier.heightIn(max = 520.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("默认保留本地。选择备份可覆盖或恢复已删除条目；备份删除记录不会执行。父条目恢复后，可能需要继续确认子条目。")
                conflict.conflicts.forEach { item ->
                    Text(item.title, fontWeight = FontWeight.Bold)
                    ConflictChoiceCard("保留本地", item.localSummary, choices[item.key] == "LOCAL") {
                        if (!busy) choices = choices + (item.key to "LOCAL")
                    }
                    ConflictChoiceCard("使用备份 / 确认恢复", item.backupSummary, choices[item.key] == "REMOTE") {
                        if (!busy) choices = choices + (item.key to "REMOTE")
                    }
                }
            }
        },
        confirmButton = { Button(enabled = !busy, onClick = { onConfirm(choices) }) { Text(if (busy) "保存中" else "确认合并") } },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text("取消") } })
}
