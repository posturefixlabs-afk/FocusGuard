package org.focusguard.companion

import android.app.Activity
import android.os.Bundle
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
    private lateinit var address: EditText
    private lateinit var token: EditText
    private lateinit var fingerprint: EditText
    private lateinit var status: TextView
    private lateinit var social: CheckBox
    private lateinit var entertainment: CheckBox
    private lateinit var appName: EditText
    private lateinit var domainName: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(28, 32, 28, 32)
        }
        fun field(hint: String, secret: Boolean = false): EditText {
            return EditText(this).apply {
                this.hint = hint
                if (secret) inputType = 129
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            }.also { content.addView(it) }
        }
        content.addView(TextView(this).apply {
            text = "FocusGuard Companion"
            textSize = 25f
        })
        content.addView(TextView(this).apply {
            text = "Connect to your FocusGuard Linux computer over your trusted Wi-Fi network. HTTPS certificate pinning is required."
            textSize = 14f
        })
        address = field("Server URL, e.g. https://192.168.18.12:8765")
        token = field("Dashboard access token", true)
        fingerprint = field("TLS SHA-256 fingerprint (64 hex characters)")
        val connect = Button(this).apply { text = "Refresh protection status" }
        content.addView(connect)
        social = CheckBox(this).apply { text = "Block social sites" }
        entertainment = CheckBox(this).apply { text = "Block entertainment" }
        content.addView(social)
        content.addView(entertainment)
        val apply = Button(this).apply { text = "Apply categories" }
        content.addView(apply)
        val start = Button(this).apply { text = "Start 50-minute focus session" }
        content.addView(start)
        val stop = Button(this).apply { text = "Stop focus session" }
        content.addView(stop)
        appName = field("Application process name, e.g. vlc")
        val addApp = Button(this).apply { text = "Block application" }
        content.addView(addApp)
        val removeApp = Button(this).apply { text = "Unblock application" }
        content.addView(removeApp)
        domainName = field("Custom blocked domain, e.g. example.com")
        val addDomain = Button(this).apply { text = "Add blocked domain" }
        content.addView(addDomain)
        val removeDomain = Button(this).apply { text = "Remove blocked domain" }
        content.addView(removeDomain)
        status = TextView(this).apply {
            text = "Not connected."
            textSize = 14f
            setPadding(0, 24, 0, 0)
        }
        content.addView(status)
        setContentView(ScrollView(this).apply { addView(content) })

        connect.setOnClickListener { runRequest(connect, "/api/status", "GET", null) { result ->
            val categories = result.optJSONArray("enabled_categories")
            social.isChecked = contains(categories, "social")
            entertainment.isChecked = contains(categories, "entertainment")
            status.text = result.toString(2)
        } }
        apply.setOnClickListener {
            val body = JSONObject()
                .put("social", social.isChecked)
                .put("entertainment", entertainment.isChecked)
            runRequest(apply, "/api/categories", "POST", body) { status.text = it.toString(2) }
        }
        start.setOnClickListener {
            runRequest(start, "/api/focus/start", "POST", JSONObject().put("minutes", 50)) {
                status.text = it.toString(2)
            }
        }
        stop.setOnClickListener {
            runRequest(stop, "/api/focus/stop", "POST", JSONObject()) {
                status.text = it.toString(2)
            }
        }
        addApp.setOnClickListener {
            val process = appName.text.toString().trim()
            runRequest(addApp, "/api/apps", "POST",
                JSONObject().put("action", "add").put("process", process)) {
                status.text = it.toString(2)
            }
        }
        removeApp.setOnClickListener {
            val process = appName.text.toString().trim()
            runRequest(removeApp, "/api/apps", "POST",
                JSONObject().put("action", "remove").put("process", process)) {
                status.text = it.toString(2)
            }
        }
        addDomain.setOnClickListener {
            val domain = domainName.text.toString().trim()
            runRequest(addDomain, "/api/domains", "POST",
                JSONObject().put("action", "add").put("domain", domain)) {
                status.text = it.toString(2)
            }
        }
        removeDomain.setOnClickListener {
            val domain = domainName.text.toString().trim()
            runRequest(removeDomain, "/api/domains", "POST",
                JSONObject().put("action", "remove").put("domain", domain)) {
                status.text = it.toString(2)
            }
        }
    }

    private fun contains(array: org.json.JSONArray?, value: String): Boolean {
        if (array == null) return false
        for (i in 0 until array.length()) if (array.optString(i) == value) return true
        return false
    }

    private fun runRequest(
        button: Button,
        path: String,
        method: String,
        body: JSONObject?,
        onSuccess: (JSONObject) -> Unit
    ) {
        val base = address.text.toString().trim().trimEnd('/')
        val accessToken = token.text.toString().trim()
        val pin = fingerprint.text.toString().filter { it.isLetterOrDigit() }.lowercase()
        button.isEnabled = false
        status.text = "Connecting securely…"
        executor.execute {
            try {
                val result = request(path, method, body, base, accessToken, pin)
                runOnUiThread { onSuccess(result) }
            } catch (error: Exception) {
                runOnUiThread { status.text = "Request failed: ${error.message}" }
            } finally {
                runOnUiThread { button.isEnabled = true }
            }
        }
    }

    private fun request(
        path: String, method: String, body: JSONObject?,
        base: String, accessToken: String, pin: String
    ): JSONObject {
        require(base.startsWith("https://")) { "Server URL must start with https://" }
        require(pin.length == 64) { "Enter the 64-character SHA-256 certificate fingerprint" }
        require(accessToken.length >= 32) { "Dashboard token is too short" }

        val connection = (URL(base + path).openConnection() as HttpsURLConnection)
        connection.sslSocketFactory = pinnedSocketFactory(pin)
        connection.hostnameVerifier = javax.net.ssl.HttpsURLConnection.getDefaultHostnameVerifier()
        connection.connectTimeout = 7000
        connection.readTimeout = 7000
        connection.requestMethod = method
        connection.setRequestProperty("Authorization", "Bearer $accessToken")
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
            val message = try { JSONObject(response).optString("error", "HTTP $code") }
            catch (_: Exception) { "HTTP $code" }
            throw IllegalStateException(message)
        }
        return JSONObject(response)
    }

    private fun pinnedSocketFactory(expectedFingerprint: String) =
        SSLContext.getInstance("TLS").apply {
            val manager = object : X509TrustManager {
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                    if (chain.isEmpty()) throw java.security.cert.CertificateException("Empty server certificate chain")
                    chain[0].checkValidity()
                    val actual = MessageDigest.getInstance("SHA-256")
                        .digest(chain[0].encoded)
                        .joinToString("") { "%02x".format(it) }
                    if (actual != expectedFingerprint) {
                        throw java.security.cert.CertificateException("TLS certificate fingerprint does not match")
                    }
                }
            }
            init(null, arrayOf<TrustManager>(manager), java.security.SecureRandom())
        }.socketFactory

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }
}
