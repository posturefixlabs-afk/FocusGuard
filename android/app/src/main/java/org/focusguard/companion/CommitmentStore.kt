package org.focusguard.companion

import android.content.Context
import android.util.Base64
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * One-time accountability credential. There is deliberately no reset path.
 * Device Owner restrictions protect the stored verifier from ordinary app-data clearing.
 */
class CommitmentStore(context: Context) {
    private val prefs = context.getSharedPreferences("focusguard_commitment", Context.MODE_PRIVATE)

    fun hasPin(): Boolean = prefs.contains(KEY_HASH) && prefs.contains(KEY_SALT)

    @Synchronized
    fun setPin(pin: String, confirmation: String) {
        require(!hasPin()) { "An accountability PIN is already configured. It cannot be reset in-app." }
        require(pin.matches(Regex("[0-9]{6,12}"))) { "Use a PIN containing 6–12 digits." }
        require(pin == confirmation) { "The PIN entries do not match." }
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val hash = derive(pin, salt)
        check(
            prefs.edit()
                .putString(KEY_SALT, Base64.encodeToString(salt, Base64.NO_WRAP))
                .putString(KEY_HASH, Base64.encodeToString(hash, Base64.NO_WRAP))
                .putInt(KEY_FAILURES, 0)
                .putLong(KEY_LOCK_UNTIL, 0L)
                .commit()
        ) { "Could not securely save the accountability PIN. Please try again." }
    }

    @Synchronized
    fun verifyPin(pin: String): Boolean {
        if (!hasPin()) return false
        val now = System.currentTimeMillis()
        val lockUntil = prefs.getLong(KEY_LOCK_UNTIL, 0L)
        if (now < lockUntil) return false
        if (now >= lockUntil && lockUntil != 0L) {
            prefs.edit().putLong(KEY_LOCK_UNTIL, 0L).putInt(KEY_FAILURES, 0).apply()
        }
        val salt = Base64.decode(prefs.getString(KEY_SALT, "") ?: "", Base64.NO_WRAP)
        val expected = Base64.decode(prefs.getString(KEY_HASH, "") ?: "", Base64.NO_WRAP)
        val valid = MessageDigest.isEqual(expected, derive(pin, salt))
        if (valid) {
            prefs.edit().putInt(KEY_FAILURES, 0).putLong(KEY_LOCK_UNTIL, 0L).apply()
            return true
        }
        val failures = prefs.getInt(KEY_FAILURES, 0) + 1
        val editor = prefs.edit().putInt(KEY_FAILURES, failures)
        if (failures >= MAX_FAILURES) editor.putLong(KEY_LOCK_UNTIL, now + LOCKOUT_MS)
        editor.apply()
        return false
    }

    fun lockoutRemainingMs(): Long = (prefs.getLong(KEY_LOCK_UNTIL, 0L) - System.currentTimeMillis()).coerceAtLeast(0L)

    private fun derive(pin: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(pin.toCharArray(), salt, ITERATIONS, 256)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    companion object {
        private const val KEY_SALT = "pin_salt"
        private const val KEY_HASH = "pin_hash"
        private const val KEY_FAILURES = "failed_attempts"
        private const val KEY_LOCK_UNTIL = "locked_until"
        private const val ITERATIONS = 120_000
        private const val MAX_FAILURES = 5
        private const val LOCKOUT_MS = 15 * 60 * 1000L
    }
}
