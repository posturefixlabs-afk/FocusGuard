package org.focusguard.companion

import java.io.ByteArrayOutputStream

object DnsWire {
    data class Question(val hostname: String, val endOffset: Int)

    fun firstQuestion(packet: ByteArray, offset: Int, length: Int): Question? {
        if (length < 17 || offset < 0 || offset + length > packet.size) return null
        val start = offset + 12
        val labels = ArrayList<String>()
        var cursor = start
        var total = 0
        while (cursor < offset + length) {
            val size = packet[cursor].toInt() and 0xff
            cursor++
            if (size == 0) break
            if ((size and 0xc0) != 0 || size > 63 || cursor + size > offset + length) return null
            total += size + 1
            if (total > 254) return null
            labels += String(packet, cursor, size, Charsets.US_ASCII)
            cursor += size
        }
        if (labels.isEmpty() || cursor + 4 > offset + length) return null
        return Question(labels.joinToString(".").lowercase(), cursor + 4 - offset)
    }

    fun nxdomain(query: ByteArray, offset: Int, length: Int): ByteArray {
        require(length >= 12 && offset >= 0 && offset + length <= query.size)
        val response = query.copyOfRange(offset, offset + length)
        val flags = u16(response, 2)
        put16(response, 2, (flags or 0x8000 or 0x0080) and 0xfff0 or 0x0003)
        put16(response, 6, 0)
        put16(response, 8, 0)
        put16(response, 10, 0)
        return response
    }

    fun u16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xff) shl 8) or (data[offset + 1].toInt() and 0xff)

    fun put16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 8).toByte()
        data[offset + 1] = value.toByte()
    }
}
