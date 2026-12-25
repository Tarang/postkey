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
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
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
import com.google.zxing.BinaryBitmap
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import io.postkey.android.security.BiometricCryptoRunner
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors
import kotlinx.coroutines.launch
import java.util.concurrent.Executors

@Composable
fun PairingScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    biometricRunner: BiometricCryptoRunner?,
    onPaired: () -> Unit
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
    var manualQrJson by remember { mutableStateOf("") }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasCameraPermission = granted
        if (granted) cameraActive = true
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text(
            text = "Pair With Your Worker",
            color = PostkeyColors.TextPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold
        )
        Text(
            text = "Scan the short-lived pairing QR from `postkey-admin init`. Postkey verifies Worker origin, challenge-response signature, wallet-key proof-of-possession, and commitment code before activating.",
            color = PostkeyColors.TextSecondary,
            fontSize = 13.sp
        )

        val pending = uiState.pendingPairingSession
        if (pending != null) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.SurfaceElevated, RoundedCornerShape(12.dp))
                    .border(2.dp, PostkeyColors.AccentBlue, RoundedCornerShape(12.dp))
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Confirm Pairing Commitment",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Worker Origin: ${pending.qr.workerUrl}",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 12.sp
                )
                Text(
                    text = "Worker ID: ${pending.qr.workerId}",
                    color = PostkeyColors.TextSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp
                )
                Text(
                    text = "Worker Key Fingerprint: ${pending.qr.workerPubFingerprint}",
                    color = PostkeyColors.TextSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp
                )
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(PostkeyColors.Background, RoundedCornerShape(10.dp))
                        .padding(14.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(
                            text = "PAIRING COMMITMENT CODE",
                            color = PostkeyColors.TextMuted,
                            fontSize = 10.sp
                        )
                        Text(
                            text = pending.verifiedCommitmentCode,
                            color = PostkeyColors.WarningAmber,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 20.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                    }
                }
                Text(
                    text = "Confirm this exact code matches your CLI terminal before signing wallet proof-of-possession.",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 12.sp
                )
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedButton(
                        onClick = { controller.cancelPendingPairing() },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Abort")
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
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Confirm & Sign PoP")
                    }
                }
            }
        } else {
            if (cameraActive && hasCameraPermission) {
                CameraXQrScannerPreview(
                    onQrScanned = { scanned ->
                        cameraActive = false
                        manualQrJson = scanned
                        scope.launch { controller.startPairing(scanned) }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(260.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .border(1.dp, PostkeyColors.AccentBlue, RoundedCornerShape(12.dp))
                )
                OutlinedButton(
                    onClick = { cameraActive = false },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Stop Camera Scanner")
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
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Scan Pairing QR Code (CameraX)")
                }
            }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.Surface, RoundedCornerShape(12.dp))
                    .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Or Paste Pairing Payload JSON",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold
                )
                OutlinedTextField(
                    value = manualQrJson,
                    onValueChange = { manualQrJson = it },
                    label = { Text("postkey/v1 Pairing JSON") },
                    minLines = 3,
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = { scope.launch { controller.startPairing(manualQrJson) } },
                    enabled = manualQrJson.isNotBlank() && !uiState.isBusy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Verify Worker Challenge")
                }
            }
        }

        uiState.pairedWorker?.let { paired ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.SurfaceElevated, RoundedCornerShape(10.dp))
                    .padding(12.dp)
            ) {
                Text("Currently Paired Worker", color = PostkeyColors.HardwareGreen, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Text(paired.workerUrl, color = PostkeyColors.TextPrimary, fontSize = 12.sp)
                Text("ID: ${paired.workerId} • Device: ${paired.deviceId}", color = PostkeyColors.TextSecondary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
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
    var delivered by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose { executor.shutdown() }
    }

    AndroidView(
        modifier = modifier,
        factory = { ctx ->
            val previewView = PreviewView(ctx)
            val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
            cameraProviderFuture.addListener({
                val cameraProvider = cameraProviderFuture.get()
                val preview = Preview.Builder().build().also {
                    it.surfaceProvider = previewView.surfaceProvider
                }
                val reader = QRCodeReader()
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                analysis.setAnalyzer(executor) { imageProxy ->
                    try {
                        if (!delivered) {
                            val plane = imageProxy.planes[0]
                            val buffer = plane.buffer
                            val bytes = ByteArray(buffer.remaining())
                            buffer.get(bytes)
                            val source = PlanarYUVLuminanceSource(
                                bytes,
                                imageProxy.width,
                                imageProxy.height,
                                0,
                                0,
                                imageProxy.width,
                                imageProxy.height,
                                false
                            )
                            val bitmap = BinaryBitmap(HybridBinarizer(source))
                            val text = runCatching { reader.decode(bitmap).text }.getOrNull()
                            if (!text.isNullOrBlank()) {
                                delivered = true
                                ContextCompat.getMainExecutor(ctx).execute { onQrScanned(text) }
                            }
                            reader.reset()
                        }
                    } finally {
                        imageProxy.close()
                    }
                }
                runCatching {
                    cameraProvider.unbindAll()
                    cameraProvider.bindToLifecycle(
                        lifecycleOwner,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        analysis
                    )
                }
            }, ContextCompat.getMainExecutor(ctx))
            previewView
        }
    )
}
