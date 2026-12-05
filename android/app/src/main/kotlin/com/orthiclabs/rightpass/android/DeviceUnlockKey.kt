package com.orthiclabs.rightpass.android

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.AtomicFile
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Why a device unlock step did not produce a key. No variant carries key material. */
internal enum class UnlockFailure {
    /** This device has not enrolled device unlock (the main app does that, W1-05). */
    NOT_ENROLLED,

    /** The enrolled biometrics changed or the key is gone: the blob was retired; password and Secret Key are the way back. */
    INVALIDATED,

    /** The person dismissed the prompt. */
    CANCELLED,

    /** No strong biometric is available or the prompt cannot run (lockout, hardware, no activity). */
    UNAVAILABLE,

    /** The prompt failed, or the key did not open the blob. */
    FAILED,
}

/**
 * The device unlock key: a 256-bit AES-GCM key in the Android Keystore that wraps a local copy of the Account Root Key
 * (docs/pack-v2/02_Architecture.md, D.5), released only by a `BiometricPrompt` with a `CryptoObject`.
 *
 * Key policy (each line is a documented `KeyGenParameterSpec` setting):
 *  - `setUserAuthenticationRequired(true)` with a validity duration of 0 (API 30+ `setUserAuthenticationParameters(0,
 *    AUTH_BIOMETRIC_STRONG)`) or -1 (API 28 and 29): **authentication for every use**, strong biometric only. No device
 *    credential fallback: a device PIN with a `CryptoObject` is not supported below API 30 and RightPass does not offer a
 *    weaker mode here. The fallback is the password with the Secret Key, in the main app.
 *  - `setInvalidatedByBiometricEnrollment(true)`: a new fingerprint or face enrolment makes the key unusable
 *    (`KeyPermanentlyInvalidatedException`), which retires the blob.
 *  - `setIsStrongBoxBacked(true)` first, falling back to the TEE-backed Keystore when the device has no StrongBox.
 *
 * Not claimed: that the key protects against a fully compromised OS, or that a device whose only biometric is "weak" face
 * unlock (Class 2) is hardware protected: such a device cannot create this key and gets [UnlockFailure.UNAVAILABLE].
 *
 * The blob (`files/vault/device-unlock.bin`): version byte 1, the 12-byte IV the Keystore chose, then ciphertext and tag,
 * with [AAD] as associated data. It is excluded from backup and device transfer (`res/xml/backup_rules.xml`): a restored blob
 * cannot be opened without its Keystore key.
 *
 * Enrolment is called by the main app after it has unlocked the vault with the password and Secret Key (W1-05). It needs the
 * root key, which only the vault can export; that call is the seam this work order leaves (see README).
 */
internal class DeviceUnlockKey(private val context: Context) {
    private val file: File get() = File(File(context.filesDir, "vault"), BLOB_NAME)

    fun isEnrolled(): Boolean = file.exists() && existingKey() != null

    /** Whether a strong biometric is enrolled and usable right now. */
    fun canAuthenticate(): Boolean =
        BiometricManager.from(context).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS

    /**
     * Prompts for the person and gives [onKey] the 32-byte root key. The callback owns the array and must wipe it (see
     * [wiping]). Exactly one of [onKey] and [onFailure] is called, on the main thread.
     */
    fun unlock(
        activity: FragmentActivity,
        title: String,
        subtitle: String?,
        negative: String,
        onKey: (ByteArray) -> Unit,
        onFailure: (UnlockFailure) -> Unit,
    ) {
        val key = existingKey()
        val blob = readBlob()
        if (key == null || blob == null) {
            onFailure(UnlockFailure.NOT_ENROLLED)
            return
        }
        val cipher = try {
            Cipher.getInstance(TRANSFORMATION).also {
                it.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, blob.iv))
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            retire()
            onFailure(UnlockFailure.INVALIDATED)
            return
        } catch (e: GeneralSecurityException) {
            onFailure(UnlockFailure.FAILED)
            return
        }
        prompt(activity, title, subtitle, negative, cipher, onFailure) { authorised ->
            try {
                authorised.updateAAD(AAD)
                onKey(authorised.doFinal(blob.sealed))
            } catch (e: GeneralSecurityException) {
                onFailure(UnlockFailure.FAILED)
            }
        }
    }

    /**
     * Creates a fresh key, prompts for the person, and seals [rootKey] under it. Replaces an earlier enrolment. The caller
     * wipes [rootKey] afterwards. Exactly one of [onDone] and [onFailure] is called, on the main thread.
     */
    fun enroll(
        activity: FragmentActivity,
        rootKey: ByteArray,
        title: String,
        negative: String,
        onDone: () -> Unit,
        onFailure: (UnlockFailure) -> Unit,
    ) {
        if (rootKey.size != ROOT_KEY_BYTES) {
            onFailure(UnlockFailure.FAILED)
            return
        }
        if (!canAuthenticate()) {
            onFailure(UnlockFailure.UNAVAILABLE)
            return
        }
        val cipher = try {
            val key = generateKey()
            Cipher.getInstance(TRANSFORMATION).also { it.init(Cipher.ENCRYPT_MODE, key) }
        } catch (e: GeneralSecurityException) {
            onFailure(UnlockFailure.FAILED)
            return
        }
        prompt(activity, title, null, negative, cipher, onFailure) { authorised ->
            try {
                authorised.updateAAD(AAD)
                val sealed = authorised.doFinal(rootKey)
                writeBlob(authorised.iv, sealed)
                onDone()
            } catch (e: GeneralSecurityException) {
                onFailure(UnlockFailure.FAILED)
            } catch (e: IOException) {
                onFailure(UnlockFailure.FAILED)
            }
        }
    }

    private fun prompt(
        activity: FragmentActivity,
        title: String,
        subtitle: String?,
        negative: String,
        cipher: Cipher,
        onFailure: (UnlockFailure) -> Unit,
        onAuthorised: (Cipher) -> Unit,
    ) {
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val authorised = result.cryptoObject?.cipher
                if (authorised == null) onFailure(UnlockFailure.FAILED) else onAuthorised(authorised)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onFailure(
                    when (errorCode) {
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_CANCELED,
                        -> UnlockFailure.CANCELLED

                        BiometricPrompt.ERROR_HW_NOT_PRESENT,
                        BiometricPrompt.ERROR_HW_UNAVAILABLE,
                        BiometricPrompt.ERROR_NO_BIOMETRICS,
                        BiometricPrompt.ERROR_LOCKOUT,
                        BiometricPrompt.ERROR_LOCKOUT_PERMANENT,
                        -> UnlockFailure.UNAVAILABLE

                        else -> UnlockFailure.FAILED
                    },
                )
            }
            // onAuthenticationFailed (one wrong finger) is not final: the prompt stays up and retries.
        }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .apply { if (subtitle != null) setSubtitle(subtitle) }
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText(negative)
            .build()
        try {
            BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
                .authenticate(info, BiometricPrompt.CryptoObject(cipher))
        } catch (e: IllegalStateException) {
            onFailure(UnlockFailure.UNAVAILABLE)
        }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    private fun existingKey(): SecretKey? =
        try {
            keyStore().getKey(ALIAS, null) as? SecretKey
        } catch (e: GeneralSecurityException) {
            null
        }

    private fun generateKey(): SecretKey {
        keyStore().deleteEntry(ALIAS)
        return try {
            generate(strongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
        } catch (e: StrongBoxUnavailableException) {
            generate(strongBox = false)
        }
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // Timeout 0: every use needs a fresh authentication, strong biometric only.
            spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            // API 28 and 29: -1 means every use needs a fingerprint (or strong biometric) authentication.
            @Suppress("DEPRECATION")
            spec.setUserAuthenticationValidityDurationSeconds(-1)
        }
        if (strongBox) spec.setIsStrongBoxBacked(true)
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        generator.init(spec.build())
        return generator.generateKey()
    }

    private class Blob(val iv: ByteArray, val sealed: ByteArray)

    private fun readBlob(): Blob? {
        val bytes = try {
            AtomicFile(file).readFully()
        } catch (e: IOException) {
            return null
        }
        if (bytes.size <= 1 + IV_BYTES + TAG_BITS / 8 || bytes[0] != VERSION) return null
        return Blob(
            iv = bytes.copyOfRange(1, 1 + IV_BYTES),
            sealed = bytes.copyOfRange(1 + IV_BYTES, bytes.size),
        )
    }

    private fun writeBlob(iv: ByteArray, sealed: ByteArray) {
        require(iv.size == IV_BYTES) { "unexpected IV length" }
        val target = file
        target.parentFile?.mkdirs()
        val atomic = AtomicFile(target)
        val out = atomic.startWrite()
        try {
            out.write(byteArrayOf(VERSION))
            out.write(iv)
            out.write(sealed)
            atomic.finishWrite(out)
        } catch (e: IOException) {
            atomic.failWrite(out)
            throw e
        }
    }

    /** The key can never open the blob again: remove both so the main app offers enrolment again. */
    private fun retire() {
        try {
            keyStore().deleteEntry(ALIAS)
        } catch (e: GeneralSecurityException) {
            // The blob is removed below either way; without it the key alone unlocks nothing.
        }
        AtomicFile(file).delete()
    }

    companion object {
        const val ROOT_KEY_BYTES = 32
        private const val ALIAS = "rightpass.device-unlock.v1"
        private const val PROVIDER = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val BLOB_NAME = "device-unlock.bin"
        private const val VERSION: Byte = 1
        private const val IV_BYTES = 12
        private const val TAG_BITS = 128
        private val AAD = "rightpass/device-unlock/1".toByteArray(Charsets.US_ASCII)

        /** Runs [block] with the root key and wipes the array afterwards, whatever happens. */
        inline fun <T> wiping(key: ByteArray, block: (ByteArray) -> T): T =
            try {
                block(key)
            } finally {
                key.fill(0)
            }
    }
}
