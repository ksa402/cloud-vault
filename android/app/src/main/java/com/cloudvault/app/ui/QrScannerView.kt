package com.cloudvault.app.ui

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.FocusMeteringAction
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import android.util.Size
import androidx.camera.view.PreviewView
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.Executors

enum class QrScanMode {
    FILL_ONLY,    // Explicitly REJECTS pairing QRs (`cvpair:1|...`)!
    PAIRING_ONLY, // Dedicated "Add Computer" flow ONLY
    LINK_ONLY,    // "Add a phone": the code shown by the new phone
}

@Composable
fun QrScannerDialog(
    mode: QrScanMode,
    title: String,
    permissionText: String,
    permissionLabel: String,
    cancelLabel: String,
    zoomLabel: String,
    onResult: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var hasPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        )
    }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        hasPermission = it
    }
    LaunchedEffect(Unit) {
        if (!hasPermission) launcher.launch(Manifest.permission.CAMERA)
    }

    var delivered by remember { mutableStateOf(false) }
    val executor = remember { Executors.newSingleThreadExecutor() }
    val reader = remember {
        MultiFormatReader().apply {
            setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE)))
        }
    }

    val previewView = remember { PreviewView(context) }
    var provider by remember { mutableStateOf<ProcessCameraProvider?>(null) }
    var camera by remember { mutableStateOf<Camera?>(null) }
    var closed by remember { mutableStateOf(false) }
    var zoom by remember { mutableFloatStateOf(1f) }
    var maxZoom by remember { mutableFloatStateOf(1f) }

    fun zoomTo(ratio: Float) {
        zoom = ratio.coerceIn(1f, maxZoom)
        camera?.cameraControl?.setZoomRatio(zoom)
    }

    DisposableEffect(Unit) {
        onDispose {
            closed = true
            provider?.unbindAll() // otherwise the camera keeps running behind the closed window
            executor.shutdown()
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().height(380.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                if (!hasPermission) {
                    Text(permissionText)
                    Spacer(Modifier.height(8.dp))
                    Button(onClick = { launcher.launch(Manifest.permission.CAMERA) }) {
                        Text(permissionLabel)
                    }
                } else {
                    AndroidView(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f)
                            .clipToBounds()
                            .pointerInput(Unit) {
                                detectTransformGestures { _, _, change, _ -> if (change != 1f) zoomTo(zoom * change) }
                            }
                            .pointerInput(Unit) {
                                detectTapGestures { at ->
                                    val point = previewView.meteringPointFactory.createPoint(at.x, at.y)
                                    camera?.cameraControl?.startFocusAndMetering(FocusMeteringAction.Builder(point).build())
                                }
                            },
                        factory = { ctx ->
                            val future = ProcessCameraProvider.getInstance(ctx)
                            future.addListener({
                                if (closed) return@addListener
                                val cameras = future.get()
                                provider = cameras
                                val preview = Preview.Builder().build().also {
                                    it.surfaceProvider = previewView.surfaceProvider
                                }
                                // The default (640x480) cannot read a code on a screen across the desk
                                val analysis = ImageAnalysis.Builder()
                                    .setResolutionSelector(
                                        ResolutionSelector.Builder()
                                            .setResolutionStrategy(
                                                ResolutionStrategy(
                                                    Size(1920, 1080),
                                                    ResolutionStrategy.FALLBACK_RULE_CLOSEST_LOWER_THEN_HIGHER,
                                                )
                                            )
                                            .build()
                                    )
                                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                    .build()
                                analysis.setAnalyzer(executor) { imageProxy ->
                                    try {
                                        if (!delivered) {
                                            val plane = imageProxy.planes[0]
                                            val buf = plane.buffer
                                            val bytes = ByteArray(buf.remaining())
                                            buf.get(bytes)
                                            val source = PlanarYUVLuminanceSource(
                                                bytes,
                                                plane.rowStride, // rows may be padded: not always equal to width
                                                imageProxy.height,
                                                0,
                                                0,
                                                imageProxy.width,
                                                imageProxy.height,
                                                false,
                                            )
                                            val bitmap = BinaryBitmap(HybridBinarizer(source))
                                            val decoded = reader.decodeWithState(bitmap).text
                                            if (!decoded.isNullOrBlank()) {
                                                delivered = true
                                                ContextCompat.getMainExecutor(ctx).execute {
                                                    onResult(decoded)
                                                }
                                            }
                                        }
                                    } catch (_: Exception) {
                                        // Frame has no QR code yet
                                    } finally {
                                        imageProxy.close()
                                    }
                                }
                                try {
                                    cameras.unbindAll()
                                    val bound = cameras.bindToLifecycle(
                                        lifecycleOwner,
                                        CameraSelector.DEFAULT_BACK_CAMERA,
                                        preview,
                                        analysis,
                                    )
                                    camera = bound
                                    // Beyond 8x the picture is only enlarged, and a shaking hand loses the code
                                    maxZoom = (bound.cameraInfo.zoomState.value?.maxZoomRatio ?: 1f).coerceIn(1f, 8f)
                                } catch (_: Exception) {}
                            }, ContextCompat.getMainExecutor(ctx))
                            previewView
                        },
                    )
                    if (maxZoom > 1f) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            TextButton(onClick = { zoomTo(zoom - 0.5f) }) { Text("−") }
                            Slider(
                                value = zoom,
                                onValueChange = { zoomTo(it) },
                                valueRange = 1f..maxZoom,
                                modifier = Modifier.weight(1f).semantics { contentDescription = zoomLabel },
                            )
                            TextButton(onClick = { zoomTo(zoom + 0.5f) }) { Text("+") }
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(cancelLabel) }
        },
    )
}
