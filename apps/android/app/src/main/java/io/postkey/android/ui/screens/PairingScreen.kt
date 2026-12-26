package io.postkey.android.ui.screens

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import io.postkey.android.security.BiometricCryptoRunner
import io.postkey.android.ui.components.AdaptivePageContainer
import io.postkey.android.ui.components.PostkeyCard
import io.postkey.android.ui.components.PostkeyTopBar
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors
import kotlinx.coroutines.launch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

@Composable
fun PairingScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    biometricRunner: BiometricCryptoRunner?,
    onPaired: () -> Unit,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    var cameraActive by remember { mutableStateOf(false) }
    var manualQrText by remember { mutableStateOf("") }
    var showManualPaste by remember { mutableStateOf(false) }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasCameraPermission = granted
        if (granted) cameraActive = true
    }

    AdaptivePageContainer(
        topBar = {
            PostkeyTopBar(
                title = "Connect Server",
                subtitle = "Scan your pairing QR code",
                onBack = onBack
            )
        }
    ) {
        Text(
            text = "Scan the temporary pairing QR code from your Postkey server. This phone cryptographically verifies your server's identity before connecting.",
            color = PostkeyColors.TextSecondary,
            fontSize = 13.sp,
            lineHeight = 19.sp
        )

        val pending = uiState.pendingPairingSession
        if (pending != null) {
            PostkeyCard(
                containerColor = PostkeyColors.SurfaceElevated,
                borderColor = PostkeyColors.AccentBlue,
                borderWidthDp = 2
            ) {
                Text(
                    text = "Confirm Pairing Code",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Server: ${pending.qr.workerUrl}",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 12.sp
                )
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(PostkeyColors.Background, RoundedCornerShape(12.dp))
                        .padding(16.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(
                            text = "VERIFICATION CODE",
                            color = PostkeyColors.TextMuted,
                            fontSize = 10.sp
                        )
                        Text(
                            text = pending.verifiedCommitmentCode,
                            color = PostkeyColors.WarningAmber,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 24.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                    }
                }
                Text(
                    text = "Make sure this code matches your computer screen before confirming with biometrics.",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 12.sp
                )
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedButton(
                        onClick = { controller.cancelPendingPairing() },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                    ) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = {
                            val runner = biometricRunner ?: return@Button
                            scope.launch {
                                val ok = controller.confirmPairing(runner)
                                if (ok) onPaired()
                            }
                        },
                        enabled = biometricRunner != null && !uiState.isBusy,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                    ) {
                        Text("Confirm & Pair")
                    }
                }
            }
        } else {
            if (cameraActive && hasCameraPermission) {
                CameraXQrScannerPreview(
                    onQrScanned = { scanned ->
                        cameraActive = false
                        manualQrText = scanned
                        scope.launch { controller.startPairing(scanned) }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(280.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .border(1.dp, PostkeyColors.AccentBlue, RoundedCornerShape(16.dp))
                )
                OutlinedButton(
                    onClick = { cameraActive = false },
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Stop Camera")
                }
            } else {
                Button(
                    onClick = {
                        if (hasCameraPermission) {
                            cameraActive = true
                        } else {
                            permissionLauncher.launch(Manifest.permission.CAMERA)
                        }
                    },
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp)
                ) {
                    Text("Scan Pairing QR Code", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                }
            }

            PostkeyCard {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { showManualPaste = !showManualPaste },
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Paste Pairing Code Manually",
                        color = PostkeyColors.TextSecondary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        text = if (showManualPaste) "Hide ▲" else "Show ▼",
                        color = PostkeyColors.TextMuted,
                        fontSize = 12.sp
                    )
                }
                if (showManualPaste) {
                    OutlinedTextField(
                        value = manualQrText,
                        onValueChange = { manualQrText = it },
                        label = { Text("Pairing Code") },
                        minLines = 3,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(
                        onClick = { scope.launch { controller.startPairing(manualQrText) } },
                        enabled = manualQrText.isNotBlank() && !uiState.isBusy,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Verify Server")
                    }
                }
            }
        }

        uiState.pairedWorker?.let { paired ->
            PostkeyCard(containerColor = PostkeyColors.SurfaceElevated) {
                Text(
                    "Connected Server",
                    color = PostkeyColors.HardwareGreen,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp
                )
                Text(paired.workerUrl, color = PostkeyColors.TextPrimary, fontSize = 13.sp)
                Text(
                    "Server ID: ${paired.workerId}",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 11.sp
                )
            }
        }

        uiState.errorMessage?.let {
            Text(it, color = PostkeyColors.DangerRed, fontSize = 12.sp)
        }
    }
}

@Composable
private fun CameraXQrScannerPreview(
    onQrScanned: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val executor = remember { Executors.newSingleThreadExecutor() }
    val disposed = remember { AtomicBoolean(false) }
    val boundProviderRef = remember { AtomicReference<ProcessCameraProvider?>(null) }
    var delivered by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose {
            disposed.set(true)
            runCatching { boundProviderRef.getAndSet(null)?.unbindAll() }
            executor.shutdown()
        }
    }

    AndroidView(
        modifier = modifier,
        factory = { ctx ->
            val previewView = PreviewView(ctx)
            val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
            cameraProviderFuture.addListener({
                if (disposed.get()) return@addListener
                val cameraProvider = runCatching { cameraProviderFuture.get() }.getOrNull() ?: return@addListener
                if (disposed.get()) {
                    runCatching { cameraProvider.unbindAll() }
                    return@addListener
                }
                boundProviderRef.set(cameraProvider)
                val preview = Preview.Builder().build().also {
                    it.surfaceProvider = previewView.surfaceProvider
                }
                val reader = QRCodeReader()
                val decodeHints = mapOf(
                    DecodeHintType.TRY_HARDER to true,
                    DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE)
                )
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                analysis.setAnalyzer(executor) { imageProxy ->
                    try {
                        if (!delivered && !disposed.get()) {
                            val plane = imageProxy.planes[0]
                            val width = imageProxy.width
                            val height = imageProxy.height
                            val rowStride = plane.rowStride
                            val pixelStride = plane.pixelStride
                            val buffer = plane.buffer
                            // Copy Y plane row-by-row respecting rowStride/pixelStride so Fold8/Pixel
                            // cameras with padded rowStride (> width) never skew QR scanlines!
                            val yData = ByteArray(width * height)
                            val rowBuf = ByteArray(rowStride)
                            val limit = buffer.limit()
                            for (row in 0 until height) {
                                val rowStart = row * rowStride
                                if (rowStart >= limit) break
                                val bytesToRead = minOf(rowStride, limit - rowStart)
                                buffer.position(rowStart)
                                buffer.get(rowBuf, 0, bytesToRead)
                                val dstOffset = row * width
                                if (pixelStride == 1) {
                                    val copyLen = minOf(width, bytesToRead)
                                    System.arraycopy(rowBuf, 0, yData, dstOffset, copyLen)
                                } else {
                                    for (col in 0 until width) {
                                        val srcIdx = col * pixelStride
                                        if (srcIdx < bytesToRead) {
                                            yData[dstOffset + col] = rowBuf[srcIdx]
                                        }
                                    }
                                }
                            }
                            val source = PlanarYUVLuminanceSource(
                                yData,
                                width,
                                height,
                                0,
                                0,
                                width,
                                height,
                                false
                            )
                            val bitmap = BinaryBitmap(HybridBinarizer(source))
                            val text = runCatching { reader.decode(bitmap, decodeHints).text }.getOrNull()
                            if (!text.isNullOrBlank() && !disposed.get()) {
                                delivered = true
                                ContextCompat.getMainExecutor(ctx).execute {
                                    if (!disposed.get()) onQrScanned(text)
                                }
                            }
                            reader.reset()
                        }
                    } finally {
                        imageProxy.close()
                    }
                }
                runCatching {
                    cameraProvider.unbindAll()
                    if (!disposed.get()) {
                        cameraProvider.bindToLifecycle(
                            lifecycleOwner,
                            CameraSelector.DEFAULT_BACK_CAMERA,
                            preview,
                            analysis
                        )
                    }
                }
                if (disposed.get()) {
                    runCatching { cameraProvider.unbindAll() }
                }
            }, ContextCompat.getMainExecutor(ctx))
            previewView
        }
    )
}
