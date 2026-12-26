package org.focusguard.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainPolicyTest {
    @Test fun normalizesHostnames() {
        assertEquals("example.com", DomainPolicy.normalize("  EXAMPLE.COM. "))
    }

    @Test fun rejectsUrlsAndWildcards() {
        listOf("https://example.com", "*.example.com", "example.com/path", "localhost").forEach {
            try { DomainPolicy.normalize(it); throw AssertionError("Expected rejection for $it") }
            catch (_: IllegalArgumentException) { }
        }
    }

    @Test fun blocksDomainAndSubdomainsOnly() {
        val blocked = setOf("example.com")
        assertTrue(DomainPolicy.isBlocked("example.com", blocked))
        assertTrue(DomainPolicy.isBlocked("www.example.com", blocked))
        assertFalse(DomainPolicy.isBlocked("notexample.com", blocked))
        assertFalse(DomainPolicy.isBlocked("example.org", blocked))
    }

    @Test fun parsesDnsQuestion() {
        val packet = byteArrayOf(
            0,1,1,0,0,1,0,0,0,0,0,0,
            7, 'e'.code.toByte(),'x'.code.toByte(),'a'.code.toByte(),'m'.code.toByte(),'p'.code.toByte(),'l'.code.toByte(),'e'.code.toByte(),
            3,'c'.code.toByte(),'o'.code.toByte(),'m'.code.toByte(),0,0,1,0,1
        )
        val question = DnsWire.firstQuestion(packet, 0, packet.size)
        assertEquals("example.com", question?.hostname)
        assertEquals(packet.size, question?.endOffset)
    }
}
