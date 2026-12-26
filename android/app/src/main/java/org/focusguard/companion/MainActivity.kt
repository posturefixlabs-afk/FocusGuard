package org.focusguard.companion

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.net.URL
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.concurrent.Executors
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import org.json.JSONObject

class MainActivity : Activity() {
    private val executor = Executors.newSingleThreadExecutor()
    private lateinit var root: LinearLayout
    private lateinit var protectionStatus: TextView
    private lateinit var protectionButton: Button
    private lateinit var adultSwitch: CheckBox
    private lateinit var domainInput: EditText
    private lateinit var domainList: LinearLayout
    private lateinit var remoteStatus: TextView
    private lateinit var serverAddress: EditText
    private lateinit var accessToken: EditText
    private lateinit var certificatePin: EditText
    private lateinit var remoteSocial: CheckBox
    private lateinit var remoteEntertainment: CheckBox
    private val policy by lazy { PolicyStore(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.rgb(10, 18, 32)
        window.navigationBarColor = Color.rgb(10, 18, 32)
        window.decorView.systemUiVisibility = 0
        buildScreen()
        refreshLocalState()
    }

    private fun buildScreen() {
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(28))
            setBackgroundColor(Color.rgb(10, 18, 32))
        }
        val scroll = ScrollView(this).apply { isFillViewport = true; addView(root) }
        setContentView(scroll)

        val brand = row()
        val mark = TextView(this).apply {
            text = "FG"
            textSize = 19f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            gravity = 17
            background = rounded(Color.rgb(22, 160, 133), 16)
            layoutParams = LinearLayout.LayoutParams(dp(52), dp(52))
        }
        brand.addView(mark)
        val brandText = column()
        brandText.addView(text("FOCUSGUARD", 19f, Color.WHITE, true))
        brandText.addView(text("YOUR ATTENTION. YOUR RULES.", 10f, Color.rgb(139, 158, 180), true))
        brand.addView(brandText.apply { setPadding(dp(14), dp(4), 0, 0) })
        root.addView(brand)
        root.addView(text("Device protection", 27f, Color.WHITE, true).apply {
            setPadding(0, dp(28), 0, dp(4))
        })
        root.addView(text("Blocking runs on this phone, even when your Linux computer is offline.", 14f, Color.rgb(160, 177, 197)))

        val protection = card()
        protection.addView(text("PROTECTION STATUS", 11f, Color.rgb(139, 158, 180), true))
        protectionStatus = text("Protection is off", 22f, Color.WHITE, true).apply {
            setPadding(0, dp(12), 0, dp(4))
        }
        protection.addView(protectionStatus)
        protection.addView(text("Local DNS filtering • Android VPN", 12f, Color.rgb(160, 177, 197)))
        protectionButton = button("Enable protection")
        protectionButton.setOnClickListener { toggleProtection() }
        protection.addView(protectionButton)
        root.addView(protection)

        val rules = card()
        rules.addView(text("BLOCKING RULES", 11f, Color.rgb(139, 158, 180), true))
        adultSwitch = CheckBox(this).apply {
            text = "Adult website protection"
            textSize = 16f
            setTextColor(Color.WHITE)
            buttonTintList = android.content.res.ColorStateList.valueOf(Color.rgb(22, 190, 155))
            setOnCheckedChangeListener { _, checked -> policy.setAdultProtectionEnabled(checked) }
        }
        rules.addView(adultSwitch)
        rules.addView(text("Blocks against the bundled 76,831-domain adult list. Enabled by default.", 12f, Color.rgb(160, 177, 197)))
        rules.addView(text("Custom blocked domains", 16f, Color.WHITE, true).apply {
            setPadding(0, dp(18), 0, dp(6))
        })
        domainInput = edit("example.com")
        rules.addView(domainInput)
        val add = button("Add domain")
        add.setOnClickListener {
            try {
                val added = policy.addDomain(domainInput.text.toString())
                domainInput.setText("")
                refreshDomainList()
                toast("Blocked $added on this phone")
            } catch (error: Exception) { toast(error.message ?: "Invalid domain") }
        }
        rules.addView(add)
        domainList = column().apply { setPadding(0, dp(10), 0, 0) }
        rules.addView(domainList)
        root.addView(rules)

        val remote = card()
        remote.addView(text("LINUX COMPANION", 11f, Color.rgb(139, 158, 180), true))
        remote.addView(text("Manage your Linux FocusGuard separately or connect to synchronize settings.", 13f, Color.rgb(160, 177, 197)))
        serverAddress = edit("https://192.168.18.12:8765")
        accessToken = edit("Linux dashboard token", true)
        certificatePin = edit("TLS SHA-256 certificate fingerprint")
        remote.addView(serverAddress)
        remote.addView(accessToken)
        remote.addView(certificatePin)
        val connect = button("Connect to Linux")
        remote.addView(connect)
        remoteStatus = text("Not connected", 12f, Color.rgb(160, 177, 197))
        remote.addView(remoteStatus)
        remoteSocial = CheckBox(this).apply { text = "Block social sites on Linux"; setTextColor(Color.WHITE) }
        remoteEntertainment = CheckBox(this).apply { text = "Block entertainment on Linux"; setTextColor(Color.WHITE) }
        remote.addView(remoteSocial)
        remote.addView(remoteEntertainment)
        val apply = button("Apply Linux categories")
        remote.addView(apply)
        val focus = button("Start Linux 50-minute focus")
        remote.addView(focus)
        val stop = button("Stop Linux focus")
        remote.addView(stop)
        connect.setOnClickListener { remoteRequest(connect, "/api/status", "GET", null) { result ->
            remoteSocial.isChecked = contains(result.optJSONArray("enabled_categories"), "social")
            remoteEntertainment.isChecked = contains(result.optJSONArray("enabled_categories"), "entertainment")
            remoteStatus.text = "Connected • Linux protection: " + result.optString("protection_status", "status received")
        } }
        apply.setOnClickListener {
            remoteRequest(apply, "/api/categories", "POST",
                JSONObject().put("social", remoteSocial.isChecked).put("entertainment", remoteEntertainment.isChecked)) {
                remoteStatus.text = "Linux categories updated."
            }
        }
        focus.setOnClickListener {
            remoteRequest(focus, "/api/focus/start", "POST", JSONObject().put("minutes", 50)) {
                remoteStatus.text = "Linux focus session started."
            }
        }
        stop.setOnClickListener {
            remoteRequest(stop, "/api/focus/stop", "POST", JSONObject()) {
                remoteStatus.text = "Linux focus session stopped."
            }
        }
        root.addView(remote)

        root.addView(text("FocusGuard • Built for deliberate work", 11f, Color.rgb(112, 132, 155)).apply {
            gravity = 17
            setPadding(0, dp(20), 0, dp(4))
        })
    }

    private fun refreshLocalState() {
        val enabled = getSharedPreferences(FocusGuardVpnService.STATUS_PREFS, MODE_PRIVATE)
            .getBoolean(FocusGuardVpnService.KEY_RUNNING, false)
        protectionStatus.text = if (enabled) "You are protected" else "Protection is off"
        protectionStatus.setTextColor(if (enabled) Color.rgb(50, 220, 170) else Color.WHITE)
        protectionButton.text = if (enabled) "Turn protection off" else "Enable protection"
        adultSwitch.isChecked = policy.adultProtectionEnabled()
        refreshDomainList()
    }

    private fun refreshDomainList() {
        domainList.removeAllViews()
        val domains = policy.domains().sorted()
        if (domains.isEmpty()) {
            domainList.addView(text("No custom domains yet.", 12f, Color.rgb(139, 158, 180)))
            return
        }
        domains.forEach { domain ->
            val item = row()
            item.addView(text(domain, 14f, Color.WHITE).apply { layoutParams = LinearLayout.LayoutParams(0, dp(44), 1f); gravity = android.view.Gravity.CENTER_VERTICAL })
            val remove = button("Remove")
            remove.setOnClickListener { policy.removeDomain(domain); refreshDomainList() }
            item.addView(remove)
            domainList.addView(item)
        }
    }

    private fun toggleProtection() {
        val active = getSharedPreferences(FocusGuardVpnService.STATUS_PREFS, MODE_PRIVATE)
            .getBoolean(FocusGuardVpnService.KEY_RUNNING, false)
        if (active) {
            startService(Intent(this, FocusGuardVpnService::class.java).setAction(FocusGuardVpnService.ACTION_STOP))
            refreshLocalState()
            return
        }
        val consent = VpnService.prepare(this)
        if (consent != null) startActivityForResult(consent, VPN_REQUEST)
        else startVpnService()
    }

    private fun startVpnService() {
        val intent = Intent(this, FocusGuardVpnService::class.java).setAction(FocusGuardVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(intent) else startService(intent)
        protectionStatus.text = "Starting protection…"
    }

    @Deprecated("Activity result API retained for minSdk compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQUEST) {
            if (resultCode == RESULT_OK) startVpnService() else toast("VPN permission is required to enable protection.")
        }
    }

    override fun onResume() {
        super.onResume()
        if (::protectionStatus.isInitialized) refreshLocalState()
    }

    private fun remoteRequest(button: Button, path: String, method: String, body: JSONObject?, success: (JSONObject) -> Unit) {
        val base = serverAddress.text.toString().trim().trimEnd('/')
        val token = accessToken.text.toString().trim()
        val pin = certificatePin.text.toString().filter { it.isLetterOrDigit() }.lowercase()
        button.isEnabled = false
        remoteStatus.text = "Connecting securely…"
        executor.execute {
            try {
                val result = request(path, method, body, base, token, pin)
                runOnUiThread { success(result) }
            } catch (error: Exception) {
                runOnUiThread { remoteStatus.text = "Connection failed: ${error.message}" }
            } finally { runOnUiThread { button.isEnabled = true } }
        }
    }

    private fun request(path: String, method: String, body: JSONObject?, base: String, token: String, pin: String): JSONObject {
        require(base.startsWith("https://")) { "Server URL must start with https://" }
        require(pin.length == 64) { "Enter the 64-character SHA-256 certificate fingerprint" }
        require(token.length >= 32) { "Dashboard token is too short" }
        val connection = URL(base + path).openConnection() as HttpsURLConnection
        connection.sslSocketFactory = pinnedSocketFactory(pin)
        connection.hostnameVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
        connection.connectTimeout = 7000
        connection.readTimeout = 7000
        connection.requestMethod = method
        connection.setRequestProperty("Authorization", "Bearer $token")
        connection.setRequestProperty("Accept", "application/json")
        if (body != null) {
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            connection.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
        }
        val code = connection.responseCode
        val stream = if (code in 200..299) connection.inputStream else connection.errorStream
        val response = stream?.bufferedReader()?.use { it.readText() } ?: ""
        connection.disconnect()
        if (code !in 200..299) {
            val message = try { JSONObject(response).optString("error", "HTTP $code") } catch (_: Exception) { "HTTP $code" }
            throw IllegalStateException(message)
        }
        return JSONObject(response)
    }

    private fun pinnedSocketFactory(expected: String) = SSLContext.getInstance("TLS").apply {
        val manager = object : X509TrustManager {
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                if (chain.isEmpty()) throw java.security.cert.CertificateException("Empty certificate chain")
                chain[0].checkValidity()
                val actual = MessageDigest.getInstance("SHA-256").digest(chain[0].encoded)
                    .joinToString("") { "%02x".format(it) }
                if (actual != expected) throw java.security.cert.CertificateException("TLS certificate fingerprint does not match")
            }
        }
        init(null, arrayOf<TrustManager>(manager), java.security.SecureRandom())
    }.socketFactory

    private fun contains(array: org.json.JSONArray?, value: String): Boolean {
        if (array == null) return false
        for (i in 0 until array.length()) if (array.optString(i) == value) return true
        return false
    }

    private fun row() = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = android.view.Gravity.CENTER_VERTICAL }
    private fun column() = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
    private fun card() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(18), dp(18), dp(18))
        background = rounded(Color.rgb(20, 32, 50), 20)
        val params = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        params.topMargin = dp(18)
        layoutParams = params
    }
    private fun text(value: String, size: Float, color: Int, bold: Boolean = false) = TextView(this).apply {
        text = value
        textSize = size
        setTextColor(color)
        if (bold) typeface = Typeface.DEFAULT_BOLD
    }
    private fun edit(hintText: String, secret: Boolean = false) = EditText(this).apply {
        hint = hintText
        textSize = 14f
        setSingleLine(true)
        setTextColor(Color.WHITE)
        setHintTextColor(Color.rgb(120, 140, 162))
        if (secret) inputType = 129
        background = rounded(Color.rgb(11, 21, 36), 12)
        setPadding(dp(13), dp(11), dp(13), dp(11))
        val params = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(50))
        params.topMargin = dp(9)
        layoutParams = params
    }
    private fun button(label: String) = Button(this).apply {
        text = label
        textSize = 13f
        isAllCaps = false
        setTextColor(Color.WHITE)
        background = rounded(Color.rgb(18, 137, 117), 12)
        val params = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48))
        params.topMargin = dp(12)
        layoutParams = params
    }
    private fun rounded(color: Int, radius: Int) = GradientDrawable().apply {
        setColor(color)
        cornerRadius = dp(radius).toFloat()
    }
    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()
    private fun toast(message: String) = android.widget.Toast.makeText(this, message, android.widget.Toast.LENGTH_SHORT).show()

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }

    companion object { private const val VPN_REQUEST = 4101 }
}
