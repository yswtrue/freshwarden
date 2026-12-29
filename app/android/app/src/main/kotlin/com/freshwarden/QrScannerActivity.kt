package com.freshwarden

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.Size
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Self-contained in-app QR scanner powered by open-source CameraX + ZXing.
 *
 * Security properties:
 * - Never delegates to external third-party scanner apps via implicit Intents.
 * - `exported="false"`, `excludeFromRecents="true"`, and `FLAG_SECURE`.
 * - Zero logging, zero persistence, and temporary frame buffers are cleared after analysis.
 */
class QrScannerActivity : ComponentActivity() {
    private lateinit var previewView: PreviewView
    private lateinit var cancelButton: Button
    private val analysisExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private val finished = AtomicBoolean(false)
    private var cameraProvider: ProcessCameraProvider? = null

    private val qrReader: MultiFormatReader = MultiFormatReader().apply {
        setHints(
            mapOf(
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                DecodeHintType.TRY_HARDER to true,
            ),
        )
    }

    private val cameraPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            startCamera()
        } else {
            finishWithError(
                ERROR_CAMERA_PERMISSION_DENIED,
                "Camera permission is required to scan QR codes.",
            )
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Prevent TOTP QR codes on the viewfinder from appearing in screenshots or Recents.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        setContentView(buildContentView())

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            startCamera()
        } else {
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    override fun onDestroy() {
        cameraProvider?.unbindAll()
        cameraProvider = null
        analysisExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun buildContentView(): View {
        val density = resources.displayMetrics.density
        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.BLACK)
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
        }

        previewView = PreviewView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
            scaleType = PreviewView.ScaleType.FILL_CENTER
        }
        root.addView(previewView)

        val frameSizePx = (240 * density).toInt()
        val reticle = View(this).apply {
            layoutParams = FrameLayout.LayoutParams(frameSizePx, frameSizePx, Gravity.CENTER)
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 16 * density
                setStroke((2.5f * density).toInt(), Color.argb(220, 255, 255, 255))
                setColor(Color.TRANSPARENT)
            }
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        root.addView(reticle)

        val baseBottomMargin = (24 * density).toInt()
        val buttonLp = FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.WRAP_CONTENT,
            FrameLayout.LayoutParams.WRAP_CONTENT,
            Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL,
        ).apply {
            bottomMargin = baseBottomMargin
        }
        cancelButton = Button(this).apply {
            text = getString(android.R.string.cancel)
            setTextColor(Color.WHITE)
            isAllCaps = false
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 8 * density
                setColor(Color.argb(165, 0, 0, 0))
            }
            val padH = (24 * density).toInt()
            val padV = (12 * density).toInt()
            setPadding(padH, padV, padH, padV)
            layoutParams = buttonLp
            setOnClickListener {
                if (finished.compareAndSet(false, true)) {
                    setResult(Activity.RESULT_CANCELED)
                    finish()
                }
            }
        }
        root.addView(cancelButton)

        ViewCompat.setOnApplyWindowInsetsListener(root) { _, insets ->
            val systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            val lp = cancelButton.layoutParams as FrameLayout.LayoutParams
            lp.bottomMargin = baseBottomMargin + systemBars.bottom
            cancelButton.layoutParams = lp
            insets
        }

        return root
    }

    private fun startCamera() {
        val future = ProcessCameraProvider.getInstance(this)
        future.addListener(
            {
                if (finished.get() || isFinishing || isDestroyed) return@addListener
                val provider = try {
                    future.get()
                } catch (_: Exception) {
                    finishWithError(
                        ERROR_SCANNER_UNAVAILABLE,
                        "Failed to initialize camera QR scanner.",
                    )
                    return@addListener
                }
                cameraProvider = provider

                val preview = Preview.Builder().build().also {
                    it.surfaceProvider = previewView.surfaceProvider
                }
                val resolutionSelector = ResolutionSelector.Builder()
                    .setResolutionStrategy(
                        ResolutionStrategy(
                            Size(1280, 720),
                            ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
                        ),
                    )
                    .build()
                val analysis = ImageAnalysis.Builder()
                    .setResolutionSelector(resolutionSelector)
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                    .also { useCase ->
                        useCase.setAnalyzer(analysisExecutor) { image ->
                            analyzeImage(image)
                        }
                    }

                val selector = if (provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA)) {
                    CameraSelector.DEFAULT_BACK_CAMERA
                } else {
                    CameraSelector.DEFAULT_FRONT_CAMERA
                }

                try {
                    provider.unbindAll()
                    provider.bindToLifecycle(this, selector, preview, analysis)
                } catch (_: Exception) {
                    finishWithError(
                        ERROR_SCANNER_UNAVAILABLE,
                        "Failed to bind camera preview for QR scanning.",
                    )
                }
            },
            ContextCompat.getMainExecutor(this),
        )
    }

    private fun analyzeImage(image: ImageProxy) {
        if (finished.get()) {
            image.close()
            return
        }
        val plane = image.planes.firstOrNull()
        if (plane == null) {
            image.close()
            return
        }

        val width = image.width
        val height = image.height
        val yBytes = ByteArray(width * height)
        try {
            copyLumaPlane(plane, width, height, yBytes)
            val source = PlanarYUVLuminanceSource(
                yBytes,
                width,
                height,
                0,
                0,
                width,
                height,
                false,
            )
            val decoded = decodeQr(source) ?: decodeQr(source.invert())
            if (!decoded.isNullOrBlank() && finished.compareAndSet(false, true)) {
                runOnUiThread {
                    cameraProvider?.unbindAll()
                    val data = Intent().putExtra(EXTRA_SCAN_RESULT, decoded)
                    setResult(Activity.RESULT_OK, data)
                    finish()
                }
            }
        } catch (_: Exception) {
            // Ignore transient frame decode failures and continue scanning.
        } finally {
            yBytes.fill(0)
            qrReader.reset()
            image.close()
        }
    }

    private fun decodeQr(source: com.google.zxing.LuminanceSource): String? = try {
        qrReader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text
    } catch (_: NotFoundException) {
        null
    }

    private fun copyLumaPlane(
        plane: ImageProxy.PlaneProxy,
        width: Int,
        height: Int,
        dst: ByteArray,
    ) {
        val buffer = plane.buffer.duplicate()
        buffer.rewind()
        val rowStride = plane.rowStride
        val pixelStride = plane.pixelStride

        if (pixelStride == 1 && rowStride == width && buffer.remaining() >= dst.size) {
            buffer.get(dst, 0, dst.size)
            return
        }

        val rowBuffer = ByteArray(rowStride)
        try {
            var dstOffset = 0
            for (row in 0 until height) {
                val rowStart = row * rowStride
                if (rowStart >= buffer.limit()) break
                buffer.position(rowStart)
                val toRead = minOf(rowStride, buffer.remaining())
                buffer.get(rowBuffer, 0, toRead)
                var col = 0
                while (col < width && dstOffset < dst.size) {
                    val srcIdx = col * pixelStride
                    dst[dstOffset++] = if (srcIdx < toRead) rowBuffer[srcIdx] else 0
                    col++
                }
            }
        } finally {
            rowBuffer.fill(0)
        }
    }

    private fun finishWithError(code: String, message: String) {
        if (!finished.compareAndSet(false, true)) return
        val data = Intent().apply {
            putExtra(EXTRA_ERROR_CODE, code)
            putExtra(EXTRA_ERROR_MESSAGE, message)
        }
        setResult(RESULT_SCAN_ERROR, data)
        finish()
    }

    companion object {
        const val EXTRA_SCAN_RESULT = "com.freshwarden.qr.SCAN_RESULT"
        const val EXTRA_ERROR_CODE = "com.freshwarden.qr.ERROR_CODE"
        const val EXTRA_ERROR_MESSAGE = "com.freshwarden.qr.ERROR_MESSAGE"
        const val RESULT_SCAN_ERROR = Activity.RESULT_FIRST_USER + 1
        const val ERROR_CAMERA_PERMISSION_DENIED = "CAMERA_PERMISSION_DENIED"
        const val ERROR_SCANNER_UNAVAILABLE = "UNAVAILABLE"
    }
}
