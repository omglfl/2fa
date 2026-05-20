package com.liaofl.twofa.scan

import android.Manifest
import android.content.pm.PackageManager
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.result.PickVisualMediaRequest
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.view.CameraController
import androidx.camera.view.LifecycleCameraController
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.mlkit.vision.barcode.BarcodeScanner
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.barcode.common.Barcode.FORMAT_QR_CODE
import com.google.mlkit.vision.common.InputImage
import com.liaofl.twofa.core.totp.OtpAuthImportParser
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

@Composable
fun TotpQrScanScreen(
    onOtpAuthUriScanned: (String) -> Unit,
    modifier: Modifier = Modifier,
    onClose: () -> Unit = {},
) {
    val context = LocalContext.current
    BackHandler(onBack = onClose)
    var galleryMessage by remember { mutableStateOf<String?>(null) }
    val galleryScanner = remember {
        BarcodeScanning.getClient(
            BarcodeScannerOptions.Builder()
                .setBarcodeFormats(FORMAT_QR_CODE)
                .build(),
        )
    }
    val galleryLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickVisualMedia(),
    ) { uri ->
        if (uri != null) {
            galleryMessage = "正在识别图片..."
            galleryScanner.scanImageUri(
                context = context,
                uri = uri,
                onOtpAuthUriScanned = onOtpAuthUriScanned,
                onMessage = { message -> galleryMessage = message },
            )
        }
    }
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasCameraPermission = granted
    }

    DisposableEffect(galleryScanner) {
        onDispose {
            galleryScanner.close()
        }
    }

    Surface(modifier = modifier.fillMaxSize(), color = Color.Black) {
        if (hasCameraPermission) {
            TotpQrCameraScanner(
                onOtpAuthUriScanned = onOtpAuthUriScanned,
                onPickImage = {
                    galleryLauncher.launch(
                        PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly),
                    )
                },
                galleryMessage = galleryMessage,
                onClose = onClose,
            )
        } else {
            CameraPermissionPrompt(
                onRequestPermission = {
                    cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                },
                onPickImage = {
                    galleryLauncher.launch(
                        PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly),
                    )
                },
                galleryMessage = galleryMessage,
                onClose = onClose,
            )
        }
    }
}

@Composable
private fun TotpQrCameraScanner(
    onOtpAuthUriScanned: (String) -> Unit,
    onPickImage: () -> Unit,
    galleryMessage: String?,
    onClose: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scanDelivered = remember { AtomicBoolean(false) }
    val analysisExecutor = remember { Executors.newSingleThreadExecutor() }
    val barcodeScanner = remember {
        BarcodeScanning.getClient(
            BarcodeScannerOptions.Builder()
                .setBarcodeFormats(FORMAT_QR_CODE)
                .build(),
        )
    }
    val analyzer = remember(barcodeScanner, onOtpAuthUriScanned) {
        OtpAuthQrAnalyzer(
            scanner = barcodeScanner,
            onOtpAuthUriScanned = { uri ->
                if (scanDelivered.compareAndSet(false, true)) {
                    onOtpAuthUriScanned(uri)
                }
            },
        )
    }
    val cameraController = remember {
        LifecycleCameraController(context).apply {
            setEnabledUseCases(CameraController.IMAGE_ANALYSIS)
        }
    }

    LaunchedEffect(cameraController, lifecycleOwner, analyzer, analysisExecutor) {
        cameraController.bindToLifecycle(lifecycleOwner)
        cameraController.setImageAnalysisAnalyzer(analysisExecutor, analyzer)
    }

    DisposableEffect(cameraController, barcodeScanner, analysisExecutor) {
        onDispose {
            cameraController.clearImageAnalysisAnalyzer()
            cameraController.unbind()
            barcodeScanner.close()
            analysisExecutor.shutdown()
        }
    }

    Box(modifier = modifier.fillMaxSize()) {
        AndroidView(
            factory = { viewContext ->
                PreviewView(viewContext).apply {
                    scaleType = PreviewView.ScaleType.FILL_CENTER
                    controller = cameraController
                }
            },
            modifier = Modifier.fillMaxSize(),
        )

        ScanOverlay(
            galleryMessage = galleryMessage,
            onPickImage = onPickImage,
            onClose = onClose,
        )
    }
}

@Composable
private fun ScanOverlay(
    galleryMessage: String?,
    onPickImage: () -> Unit,
    onClose: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Box(modifier = modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .align(Alignment.TopCenter)
                .background(Color.Black.copy(alpha = 0.42f))
                .padding(horizontal = 8.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconButton(onClick = onClose) {
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = "返回",
                    tint = Color.White,
                )
            }
            Text(
                text = "扫描 2FA 二维码",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                color = Color.White,
            )
        }

        Box(
            modifier = Modifier
                .size(248.dp)
                .align(Alignment.Center)
                .clip(RoundedCornerShape(18.dp))
                .background(Color.White.copy(alpha = 0.16f)),
        )

        Column(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(24.dp)
                .clip(RoundedCornerShape(8.dp))
                .background(Color.Black.copy(alpha = 0.56f))
                .padding(horizontal = 14.dp, vertical = 10.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = galleryMessage ?: "将 otpauth:// 或迁移二维码放入取景框",
                color = Color.White,
                style = MaterialTheme.typography.bodyMedium,
            )
            Button(onClick = onPickImage) {
                Text(text = "从相册选择")
            }
        }
    }
}

@Composable
private fun CameraPermissionPrompt(
    onRequestPermission: () -> Unit,
    onPickImage: () -> Unit,
    galleryMessage: String?,
    onClose: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(28.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Icon(
            imageVector = Icons.Filled.Add,
            contentDescription = null,
            tint = Color.White,
            modifier = Modifier.size(48.dp),
        )
        Spacer(modifier = Modifier.height(18.dp))
        Text(
            text = "需要相机权限",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.SemiBold,
            color = Color.White,
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = galleryMessage ?: "授权后即可扫描 otpauth:// 或迁移二维码，也可以从本地图库选择二维码图片。",
            style = MaterialTheme.typography.bodyMedium,
            color = Color.White.copy(alpha = 0.76f),
        )
        Spacer(modifier = Modifier.height(22.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(onClick = onRequestPermission) {
                Text(text = "授权相机")
            }
            Button(onClick = onPickImage) {
                Text(text = "选择图片")
            }
            Button(onClick = onClose) {
                Text(text = "返回")
            }
        }
    }
}

private fun BarcodeScanner.scanImageUri(
    context: android.content.Context,
    uri: Uri,
    onOtpAuthUriScanned: (String) -> Unit,
    onMessage: (String) -> Unit,
) {
    val image = try {
        InputImage.fromFilePath(context, uri)
    } catch (error: Exception) {
        onMessage("无法读取这张图片。")
        return
    }

    process(image)
        .addOnSuccessListener { barcodes ->
            val otpAuthUri = barcodes.firstOtpAuthUri()
            if (otpAuthUri == null) {
                onMessage("图片中未识别到支持的 2FA 二维码。")
            } else {
                onOtpAuthUriScanned(otpAuthUri)
            }
        }
        .addOnFailureListener {
            onMessage("图片二维码识别失败。")
        }
}

private class OtpAuthQrAnalyzer(
    private val scanner: BarcodeScanner,
    private val onOtpAuthUriScanned: (String) -> Unit,
) : ImageAnalysis.Analyzer {
    private val isProcessing = AtomicBoolean(false)
    private val hasMatched = AtomicBoolean(false)

    override fun analyze(imageProxy: ImageProxy) {
        if (hasMatched.get() || !isProcessing.compareAndSet(false, true)) {
            imageProxy.close()
            return
        }

        val mediaImage = imageProxy.image
        if (mediaImage == null) {
            finishFrame(imageProxy)
            return
        }

        val image = InputImage.fromMediaImage(mediaImage, imageProxy.imageInfo.rotationDegrees)
        scanner.process(image)
            .addOnSuccessListener { barcodes ->
                barcodes.firstOtpAuthUri()?.let { uri ->
                    if (hasMatched.compareAndSet(false, true)) {
                        onOtpAuthUriScanned(uri)
                    }
                }
            }
            .addOnCompleteListener {
                finishFrame(imageProxy)
            }
    }

    private fun finishFrame(imageProxy: ImageProxy) {
        imageProxy.close()
        isProcessing.set(false)
    }
}

private fun List<Barcode>.firstOtpAuthUri(): String? =
    firstNotNullOfOrNull { barcode ->
        barcode.rawValue
            ?.trim()
            ?.takeIf { value -> OtpAuthImportParser.isSupported(value) }
    }
