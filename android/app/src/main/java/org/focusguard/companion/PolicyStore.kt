package org.focusguard.companion

import android.content.Context

class PolicyStore(context: Context) {
    private val prefs = context.getSharedPreferences("focusguard_local_policy", Context.MODE_PRIVATE)

    fun domains(): Set<String> = prefs.getStringSet(KEY_DOMAINS, emptySet())?.toSet() ?: emptySet()
    fun adultProtectionEnabled(): Boolean = prefs.getBoolean(KEY_ADULT_ENABLED, true)

    fun setAdultProtectionEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_ADULT_ENABLED, enabled).apply()
    }

    fun addDomain(input: String): String {
        val domain = DomainPolicy.normalize(input)
        val updated = domains().toMutableSet().apply { add(domain) }
        prefs.edit().putStringSet(KEY_DOMAINS, updated).apply()
        return domain
    }

    fun removeDomain(domain: String) {
        val updated = domains().toMutableSet().apply { remove(domain) }
        prefs.edit().putStringSet(KEY_DOMAINS, updated).apply()
    }

    companion object {
        private const val KEY_DOMAINS = "blocked_domains"
        private const val KEY_ADULT_ENABLED = "adult_protection_enabled"
    }
}
