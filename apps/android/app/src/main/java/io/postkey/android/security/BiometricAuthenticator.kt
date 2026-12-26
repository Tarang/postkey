package io.postkey.android.security

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.security.Signature
import javax.crypto.Cipher
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Biometric prompt runner strictly requiring `BIOMETRIC_STRONG` + `BiometricPrompt.CryptoObject`.
 * Never permits weak biometrics or device PIN fallback for hardware spending keys.
 */
interface BiometricCryptoRunner {
    suspend fun authenticateCipher(
        title: String,
        subtitle: String,
        negativeButtonText: String,
        cipher: Cipher
    ): Cipher

    suspend fun authenticateSignature(
        title: String,
        subtitle: String,
        negativeButtonText: String,
        signature: Signature
    ): Signature
}

class AndroidBiometricCryptoRunner(
    private val activity: FragmentActivity
) : BiometricCryptoRunner {

    private fun verifyStrongBiometricsAvailable() {
        val manager = BiometricManager.from(activity)
        val status = manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        if (status != BiometricManager.BIOMETRIC_SUCCESS) {
            throw HardwareSecurityException.BiometricAuthenticationFailed(
                "Strong biometric hardware authentication (Class 3) is unavailable (code=$status)"
            )
        }
    }

    override suspend fun authenticateCipher(
        title: String,
        subtitle: String,
        negativeButtonText: String,
        cipher: Cipher
    ): Cipher {
        verifyStrongBiometricsAvailable()
        val cryptoObject = BiometricPrompt.CryptoObject(cipher)
        val resultCrypto = promptWithCryptoObject(title, subtitle, negativeButtonText, cryptoObject)
        return resultCrypto.cipher
            ?: throw HardwareSecurityException.BiometricAuthenticationFailed("BiometricPrompt returned null Cipher")
    }

    override suspend fun authenticateSignature(
        title: String,
        subtitle: String,
        negativeButtonText: String,
        signature: Signature
    ): Signature {
        verifyStrongBiometricsAvailable()
        val cryptoObject = BiometricPrompt.CryptoObject(signature)
        val resultCrypto = promptWithCryptoObject(title, subtitle, negativeButtonText, cryptoObject)
        return resultCrypto.signature
            ?: throw HardwareSecurityException.BiometricAuthenticationFailed("BiometricPrompt returned null Signature")
    }

    private suspend fun promptWithCryptoObject(
        title: String,
        subtitle: String,
        negativeButtonText: String,
        cryptoObject: BiometricPrompt.CryptoObject
    ): BiometricPrompt.CryptoObject = withContext(Dispatchers.Main.immediate) {
        if (activity.isFinishing || activity.isDestroyed) {
            throw HardwareSecurityException.BiometricAuthenticationFailed(
                "Activity is not active for biometric authentication"
            )
        }
        suspendCancellableCoroutine { cont ->
            val executor = ContextCompat.getMainExecutor(activity)
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (!cont.isActive) return
                    val authenticated = result.cryptoObject
                    if (authenticated == null) {
                        cont.resumeWithException(
                            HardwareSecurityException.BiometricAuthenticationFailed(
                                "Authentication succeeded without bound CryptoObject"
                            )
                        )
                    } else {
                        cont.resume(authenticated)
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (!cont.isActive) return
                    cont.resumeWithException(
                        HardwareSecurityException.BiometricAuthenticationFailed(
                            "Biometric auth error ($errorCode): $errString"
                        )
                    )
                }

                override fun onAuthenticationFailed() {
                    // System prompt remains open for retry; do not fail coroutine prematurely.
                }
            }

            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setNegativeButtonText(negativeButtonText)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setConfirmationRequired(true)
                .build()

            val prompt = BiometricPrompt(activity, executor, callback)
            cont.invokeOnCancellation { prompt.cancelAuthentication() }
            prompt.authenticate(promptInfo, cryptoObject)
        }
    }
}
