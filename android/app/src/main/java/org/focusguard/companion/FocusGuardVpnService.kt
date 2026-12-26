package org.focusguard.companion

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean

class FocusGuardVpnService : VpnService() {
    private var tunnel: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private var worker: Thread? = null
    private val policy by lazy { PolicyStore(this) }
    private val adultDomains: Set<String> by lazy {
        assets.open("adult-domains.txt").bufferedReader().useLines { lines ->
            lines.map { it.trim().lowercase() }.filter { it.isNotEmpty() && !it.startsWith("#") }.toSet()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopProtection()
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(NOTIFICATION_ID, notification())
        startProtection()
        return START_STICKY
    }

    private fun startProtection() {
        if (running.get()) return
        try {
            val descriptor = Builder()
                .setSession("FocusGuard protection")
                .setMtu(1500)
                .addAddress(VPN_ADDRESS, 32)
                .addDnsServer(DNS_ADDRESS)
                .addRoute(DNS_ADDRESS, 32)
                .addRoute("1.1.1.1", 32)
                .addRoute("1.0.0.1", 32)
                .addRoute("8.8.8.8", 32)
                .addRoute("8.8.4.4", 32)
                .addRoute("9.9.9.9", 32)
                .addRoute("149.112.112.112", 32)
                .addRoute("208.67.222.222", 32)
                .addRoute("208.67.220.220", 32)
                .establish() ?: throw IllegalStateException("Android did not allow the VPN interface.")
            tunnel = descriptor
            running.set(true)
            getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit().putBoolean(KEY_RUNNING, true).apply()
            getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit()
                .putBoolean(KEY_RUNNING, true)
                .remove(KEY_LAST_ERROR)
                .apply()
            worker = Thread({
                try {
                    processDns(descriptor)
                } catch (error: Exception) {
                    if (running.get()) {
                        getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit()
                            .putString(KEY_LAST_ERROR, error.message ?: error.javaClass.simpleName)
                            .apply()
                    }
                } finally {
                    // A live flag is meaningful only while the DNS worker is alive.
                    if (running.compareAndSet(true, false)) {
                        getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit()
                            .putBoolean(KEY_RUNNING, false)
                            .apply()
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    }
                }
            }, "FocusGuard-DNS").apply {
                isDaemon = true
                start()
            }
        } catch (_: Exception) {
            running.set(false)
            getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit()
                .putBoolean(KEY_RUNNING, false)
                .putString(KEY_LAST_ERROR, "VPN startup failed")
                .apply()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun processDns(descriptor: ParcelFileDescriptor) {
        val input = FileInputStream(descriptor.fileDescriptor)
        val output = FileOutputStream(descriptor.fileDescriptor)
        val buffer = ByteArray(32767)
        while (running.get()) {
            try {
                val size = input.read(buffer)
                if (size <= 0) continue
                val reply = handleIpv4Udp(buffer, size) ?: continue
                output.write(reply)
            } catch (error: Exception) {
                if (!running.get()) break
                // Do not silently keep reporting protection when the packet worker has failed.
                throw error
            }
        }
    }

    private fun handleIpv4Udp(packet: ByteArray, size: Int): ByteArray? {
        if (size < 28 || (packet[0].toInt() ushr 4 and 0xf) != 4) return null
        val ipHeader = (packet[0].toInt() and 0x0f) * 4
        if (ipHeader < 20 || size < ipHeader + 8 || (packet[9].toInt() and 0xff) != 17) return null
        val udp = ipHeader
        val sourcePort = DnsWire.u16(packet, udp)
        val destinationPort = DnsWire.u16(packet, udp + 2)
        if (destinationPort != 53) return null
        val dnsLength = DnsWire.u16(packet, udp + 4) - 8
        if (dnsLength < 12 || udp + 8 + dnsLength > size) return null
        val question = DnsWire.firstQuestion(packet, udp + 8, dnsLength) ?: return null
        val isAdultBlocked = policy.adultProtectionEnabled() && DomainPolicy.isBlocked(question.hostname, adultDomains)
        val isCustomBlocked = DomainPolicy.isBlocked(question.hostname, policy.domains())
        val dnsReply = if (isAdultBlocked || isCustomBlocked) {
            DnsWire.nxdomain(packet, udp + 8, dnsLength)
        } else {
            forwardDns(packet, udp + 8, dnsLength) ?: return null
        }
        val sourceIp = packet.copyOfRange(12, 16)
        val destinationIp = packet.copyOfRange(16, 20)
        val response = ByteArray(20 + 8 + dnsReply.size)
        response[0] = 0x45
        response[1] = 0
        DnsWire.put16(response, 2, response.size)
        DnsWire.put16(response, 4, 0)
        DnsWire.put16(response, 6, 0x4000)
        response[8] = 64
        response[9] = 17
        System.arraycopy(destinationIp, 0, response, 12, 4)
        System.arraycopy(sourceIp, 0, response, 16, 4)
        DnsWire.put16(response, 10, checksum(response, 0, 20))
        DnsWire.put16(response, 20, 53)
        DnsWire.put16(response, 22, sourcePort)
        DnsWire.put16(response, 24, 8 + dnsReply.size)
        DnsWire.put16(response, 26, 0)
        System.arraycopy(dnsReply, 0, response, 28, dnsReply.size)
        return response
    }

    private fun forwardDns(queryPacket: ByteArray, offset: Int, length: Int): ByteArray? = try {
        DatagramSocket().use { socket ->
            if (!protect(socket)) return null
            socket.soTimeout = 3500
            val query = queryPacket.copyOfRange(offset, offset + length)
            socket.send(DatagramPacket(query, query.size, InetAddress.getByName(UPSTREAM_DNS), 53))
            val response = ByteArray(4096)
            val received = DatagramPacket(response, response.size)
            socket.receive(received)
            response.copyOf(received.length)
        }
    } catch (_: Exception) { null }

    private fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i < offset + length) {
            val high = data[i].toInt() and 0xff
            val low = if (i + 1 < offset + length) data[i + 1].toInt() and 0xff else 0
            sum += (high shl 8) or low
            i += 2
        }
        while ((sum ushr 16) != 0L) sum = (sum and 0xffff) + (sum ushr 16)
        return sum.inv().toInt() and 0xffff
    }

    private fun notification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "Protection status", NotificationManager.IMPORTANCE_LOW)
        )
        val openApp = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL_ID)
            else @Suppress("DEPRECATION") Notification.Builder(this)
        return builder.setSmallIcon(R.drawable.ic_stat_focusguard)
            .setContentTitle("FocusGuard is protecting this device")
            .setContentText("Local DNS filtering is active.")
            .setContentIntent(openApp).setOngoing(true).build()
    }

    private fun stopProtection() {
        running.set(false)
        try { tunnel?.close() } catch (_: Exception) {}
        tunnel = null
        worker?.interrupt()
        worker = null
        getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit().putBoolean(KEY_RUNNING, false).apply()
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() {
        stopProtection()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopProtection()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "org.focusguard.companion.START_VPN"
        const val ACTION_STOP = "org.focusguard.companion.STOP_VPN"
        const val STATUS_PREFS = "focusguard_vpn_status"
        const val KEY_RUNNING = "running"
        const val KEY_LAST_ERROR = "last_error"
        const val VPN_ADDRESS = "10.111.222.1"
        const val DNS_ADDRESS = "10.111.222.2"
        const val UPSTREAM_DNS = "1.1.1.1"
        private const val CHANNEL_ID = "focusguard_protection"
        private const val NOTIFICATION_ID = 4102
    }
}
