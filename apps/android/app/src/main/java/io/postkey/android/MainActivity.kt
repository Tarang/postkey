package io.postkey.android

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import io.postkey.android.security.AndroidBiometricCryptoRunner
import io.postkey.android.ui.screens.PostkeyRootScreen
import io.postkey.android.ui.theme.PostkeyTheme

/**
 * FragmentActivity host required by `androidx.biometric.BiometricPrompt` + `CryptoObject`.
 */
class MainActivity : FragmentActivity() {

    private lateinit var biometricRunner: AndroidBiometricCryptoRunner

    private val requestNotificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ ->
            // Push is strictly optional; inbox polling/WS works regardless of permission grant.
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        biometricRunner = AndroidBiometricCryptoRunner(this)
        val app = application as PostkeyApp

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
            ) {
                requestNotificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        setContent {
            PostkeyTheme {
                PostkeyRootScreen(
                    controller = app.controller,
                    biometricRunner = biometricRunner,
                    onFlagSecureChanged = { secure ->
                        if (secure) {
                            window.setFlags(
                                WindowManager.LayoutParams.FLAG_SECURE,
                                WindowManager.LayoutParams.FLAG_SECURE
                            )
                        } else {
                            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        }
                    }
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        val app = application as PostkeyApp
        app.controller.refreshLocalSnapshot()
        app.controller.startLiveInbox()
    }

    override fun onStop() {
        super.onStop()
        val app = application as PostkeyApp
        app.controller.stopLiveInbox()
    }
}
