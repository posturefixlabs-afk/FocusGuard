package org.focusguard.companion

import java.net.IDN
import java.util.Locale

object DomainPolicy {
    fun normalize(input: String): String {
        val raw = input.trim().trimEnd('.').lowercase(Locale.ROOT)
        require(raw.isNotEmpty()) { "Enter a domain." }
        require(raw.length <= 253) { "Domain is too long." }
        require(!raw.contains("://") && !raw.contains('/') && !raw.contains(':') && !raw.contains('*')) {
            "Enter a hostname only, without a URL, path, port or wildcard."
        }
        val ascii = try { IDN.toASCII(raw, IDN.USE_STD3_ASCII_RULES) }
        catch (_: IllegalArgumentException) { throw IllegalArgumentException("That domain name is not valid.") }
        val labels = ascii.split('.')
        require(labels.size >= 2 && labels.all { it.isNotEmpty() && it.length <= 63 }) {
            "Enter a complete domain, such as example.com."
        }
        require(labels.all { it.first().isLetterOrDigit() && it.last().isLetterOrDigit() }) {
            "Domain labels must start and end with a letter or number."
        }
        return ascii
    }

    fun isBlocked(hostname: String, blocked: Set<String>): Boolean {
        var candidate = hostname.trimEnd('.').lowercase(Locale.ROOT)
        while (candidate.isNotEmpty()) {
            if (blocked.contains(candidate)) return true
            val separator = candidate.indexOf('.')
            if (separator < 0) break
            candidate = candidate.substring(separator + 1)
        }
        return false
    }
}
