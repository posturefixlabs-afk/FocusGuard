package org.focusguard.companion

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.text.InputType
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
    private lateinit var commitmentStatus: TextView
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
    private val commitment by lazy { CommitmentStore(this) }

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
        }
        configureAdultSwitchListener()
        rules.addView(adultSwitch)
        rules.addView(text("Blocks against an expanded, multi-source adult-domain list. Enabled by default.", 12f, Color.rgb(160, 177, 197)))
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

        val commitmentCard = card()
        commitmentCard.addView(text("COMMITMENT MODE", 11f, Color.rgb(139, 158, 180), true))
        commitmentStatus = text("Checking device management…", 14f, Color.WHITE, true).apply {
            setPadding(0, dp(10), 0, dp(6))
        }
        commitmentCard.addView(commitmentStatus)
        commitmentCard.addView(text(
            "A trusted person sets the one-time PIN. Removing rules or disabling protection then requires their authorization.",
            12f, Color.rgb(160, 177, 197)
        ))
        val pinSetup = button("Set accountability PIN with trusted person")
        pinSetup.setOnClickListener { configureAccountabilityPin() }
        commitmentCard.addView(pinSetup)
        val ownerSetup = button("Apply device-owner protection")
        ownerSetup.setOnClickListener { configureDeviceOwner() }
        commitmentCard.addView(ownerSetup)
        root.addView(commitmentCard)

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
        val prefs = getSharedPreferences(FocusGuardVpnService.STATUS_PREFS, MODE_PRIVATE)
        val serviceRunning = prefs.getBoolean(FocusGuardVpnService.KEY_RUNNING, false)
        val vpnTransportActive = getSystemService(ConnectivityManager::class.java).allNetworks.any { network ->
            getSystemService(ConnectivityManager::class.java).getNetworkCapabilities(network)
                ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
        val enabled = serviceRunning && vpnTransportActive
        protectionStatus.text = when {
            enabled -> "You are protected"
            serviceRunning -> "VPN status unverified — not protected"
            prefs.contains(FocusGuardVpnService.KEY_LAST_ERROR) -> "Protection failed to start"
            else -> "Protection is off"
        }
        protectionStatus.setTextColor(
            if (enabled) Color.rgb(50, 220, 170)
            else if (serviceRunning) Color.rgb(255, 190, 80)
            else Color.WHITE
        )
        protectionButton.text = if (serviceRunning) "Turn protection off" else "Enable protection"
        adultSwitch.setOnCheckedChangeListener(null)
        adultSwitch.isChecked = policy.adultProtectionEnabled()
        configureAdultSwitchListener()
        refreshDomainList()
        refreshCommitmentState()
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
            remove.setOnClickListener { requestAuthorization { policy.removeDomain(domain); refreshDomainList() } }
            item.addView(remove)
            domainList.addView(item)
        }
    }


    private fun configureAdultSwitchListener() {
        adultSwitch.setOnCheckedChangeListener { _, checked ->
            if (checked) {
                policy.setAdultProtectionEnabled(true)
            } else {
                // Restore the visual state immediately; only commit the change after trustee authorization.
                adultSwitch.setOnCheckedChangeListener(null)
                adultSwitch.isChecked = true
                configureAdultSwitchListener()
                if (!commitment.hasPin()) {
                    toast("Set an accountability PIN with your trusted person first.")
                } else {
                    requestAuthorization {
                        adultSwitch.setOnCheckedChangeListener(null)
                        adultSwitch.isChecked = false
                        configureAdultSwitchListener()
                        policy.setAdultProtectionEnabled(false)
                    }
                }
            }
        }
    }

    private fun refreshCommitmentState() {
        if (!::commitmentStatus.isInitialized) return
        val owner = DeviceOwnerPolicy.isOwner(this)
        val pin = commitment.hasPin()
        commitmentStatus.text = buildString {
            append(if (owner) "DEVICE OWNER: ENROLLED" else "DEVICE OWNER: NOT ENROLLED")
            append("\n")
            append(if (pin) "Accountability PIN: configured" else "Accountability PIN: not configured")
            if (owner) append("\nUninstall and VPN settings restrictions can be enforced.")
            else append("\nApp-level controls alone can still be bypassed by uninstalling or clearing app data.")
        }
        commitmentStatus.setTextColor(if (owner && pin) Color.rgb(50, 220, 170) else Color.WHITE)
    }

    private fun configureAccountabilityPin() {
        if (BuildConfig.BUILD_TYPE != "release" || !DeviceOwnerPolicy.isOwner(this)) {
            toast("Enroll the stable-signed release build as Device Owner before configuring the accountability PIN.")
            return
        }
        if (commitment.hasPin()) {
            toast("The accountability PIN is already configured and cannot be reset in-app.")
            return
        }
        val first = EditText(this).apply {
            hint = "6–12 digit PIN"
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        }
        val second = EditText(this).apply {
            hint = "Confirm PIN"
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        }
        val fields = column().apply {
            setPadding(dp(20), dp(8), dp(20), 0)
            addView(first)
            addView(second)
        }
        AlertDialog.Builder(this)
            .setTitle("Trusted-person setup")
            .setMessage("Ask your trusted person to enter a new PIN. They should keep it private from you. This PIN cannot be reset inside FocusGuard.")
            .setView(fields)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Save PIN") { _, _ ->
                try {
                    commitment.setPin(first.text.toString(), second.text.toString())
                    refreshCommitmentState()
                    toast("Accountability PIN configured.")
                } catch (error: Exception) {
                    toast(error.message ?: "Could not configure PIN.")
                }
            }
            .show()
    }

    private fun requestAuthorization(action: () -> Unit) {
        if (!commitment.hasPin()) {
            toast("A trusted person must configure the accountability PIN first.")
            return
        }
        val remaining = commitment.lockoutRemainingMs()
        if (remaining > 0) {
            toast("PIN locked for ${(remaining / 60000L) + 1} more minute(s).")
            return
        }
        val field = EditText(this).apply {
            hint = "Trusted-person PIN"
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        }
        AlertDialog.Builder(this)
            .setTitle("Authorization required")
            .setMessage("Ask your trusted person to enter the accountability PIN.")
            .setView(field)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Authorize") { _, _ ->
                if (commitment.verifyPin(field.text.toString())) {
                    action()
                } else {
                    val wait = commitment.lockoutRemainingMs()
                    if (wait > 0) toast("Too many attempts. Locked for 15 minutes.")
                    else toast("Incorrect PIN.")
                }
            }
            .show()
    }

    private fun configureDeviceOwner() {
        if (BuildConfig.BUILD_TYPE != "release") {
            AlertDialog.Builder(this)
                .setTitle("Stable release APK required")
                .setMessage("This debug APK is for testing only. Do not enroll it as Device Owner. Configure the permanent release-signing key in GitHub Actions, download the signed release APK, install it, and only then enroll Device Owner.")
                .setPositiveButton("OK", null)
                .show()
            return
        }
        if (!DeviceOwnerPolicy.isOwner(this)) {
            AlertDialog.Builder(this)
                .setTitle("Device Owner enrollment required")
                .setMessage(
                    "This stronger mode requires a factory-reset phone with no Google or Samsung accounts added before enrollment. After the reset, finish setup without adding accounts, install this APK, enable Developer options and Wireless debugging, pair ADB from your Linux computer, then run:\n\nadb shell dpm set-device-owner org.focusguard.companion/.FocusGuardDeviceAdminReceiver\n\nReopen FocusGuard and tap Apply device-owner protection. Do not reset until you have the replacement APK and can complete these steps."
                )
                .setPositiveButton("Understood", null)
                .show()
            return
        }
        val consent = VpnService.prepare(this)
        if (consent != null) {
            startActivityForResult(consent, OWNER_VPN_REQUEST)
        } else {
            applyDeviceOwnerPolicies()
        }
    }

    private fun applyDeviceOwnerPolicies() {
        try {
            commitmentStatus.text = DeviceOwnerPolicy.apply(this)
            refreshCommitmentState()
            toast("Device Owner restrictions applied.")
        } catch (error: Exception) {
            refreshCommitmentState()
            AlertDialog.Builder(this)
                .setTitle("Could not apply all device restrictions")
                .setMessage(error.message ?: "Android rejected a device policy.")
                .setPositiveButton("OK", null)
                .show()
        }
    }

    private fun toggleProtection() {
        val active = getSharedPreferences(FocusGuardVpnService.STATUS_PREFS, MODE_PRIVATE)
            .getBoolean(FocusGuardVpnService.KEY_RUNNING, false)
        if (active) {
            requestAuthorization {
                startService(Intent(this, FocusGuardVpnService::class.java).setAction(FocusGuardVpnService.ACTION_STOP))
                refreshLocalState()
            }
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
        } else if (requestCode == OWNER_VPN_REQUEST) {
            if (resultCode == RESULT_OK) {
                startVpnService()
                applyDeviceOwnerPolicies()
            } else toast("VPN permission is required before setting FocusGuard as always-on VPN.")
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

    companion object { private const val VPN_REQUEST = 4101; private const val OWNER_VPN_REQUEST = 4102 }
}
