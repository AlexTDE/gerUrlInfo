package com.example.geturlinfo.scanner

import okhttp3.OkHttpClient
import okhttp3.Request
import org.jsoup.Jsoup
import org.xbill.DNS.Lookup
import org.xbill.DNS.Type
import org.apache.commons.net.whois.WhoisClient
import java.net.URI
import java.net.InetAddress
import java.security.cert.X509Certificate
import javax.net.ssl.SSLSocketFactory
import java.text.SimpleDateFormat
import java.util.*
import java.net.SocketTimeoutException
import java.net.UnknownHostException

data class ScanResult(
    val url: String,
    val finalUrl: String?,
    val statusCode: Int?,
    val isHttps: Boolean,
    val sslIssuer: String?,
    val sslValidFrom: Date?,
    val sslValidTo: Date?,
    val ageDays: Int?,
    val registrar: String?,
    val hasMx: Boolean?,
    val mxRecordsJson: String?,
    val ip: String?,
    val subdomainCount: Int?,
    val hasLoginForm: Boolean?,
    val hasIframe: Boolean?,
    val jsEvalLike: Boolean?,
    val overlayAttempt: Boolean?,
    val notificationInjection: Boolean?,
    val webviewMisuse: String?,
    val instantAppFlag: Boolean?,
    val collectedAt: Long = System.currentTimeMillis()
)

object Scanner {

    private val client = OkHttpClient.Builder()
        .followRedirects(true)
        .followSslRedirects(true)
        .retryOnConnectionFailure(true)
        .build()

    /** Добавляет https:// если не указано */
    fun normalizeUrl(raw: String): String {
        val t = raw.trim()
        return if (t.startsWith("http://") || t.startsWith("https://")) t else "https://$t"
    }

    suspend fun scanUrl(urlIn: String): ScanResult? {
        val url = normalizeUrl(urlIn)
        var finalUrl: String? = null
        var statusCode: Int? = null
        var html: String? = null
        var ip: String? = null
        var sslIssuer: String? = null
        var sslValidFrom: Date? = null
        var sslValidTo: Date? = null
        var registrar: String? = null
        var ageDays: Int? = null
        var hasMx: Boolean? = null
        var mxRecordsJson: String? = null
        var subdomainCount: Int? = null
        var hasLoginForm: Boolean? = null
        var hasIframe: Boolean? = null
        var jsEvalLike: Boolean? = null
        var overlayAttempt: Boolean? = null
        var notificationInjection: Boolean? = null
        var webviewMisuse: String? = null
        var instantAppFlag: Boolean? = null

        // 1️⃣ HTTP-запрос
        try {
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", "PhishCollector/1.0")
                .build()

            val resp = client.newCall(req).execute()
            statusCode = resp.code
            finalUrl = resp.request.url.toString()
            html = resp.body?.string()

            if (!html.isNullOrEmpty()) {
                val doc = Jsoup.parse(html)
                hasLoginForm = doc.select("input[type=password]").isNotEmpty()
                hasIframe = doc.select("iframe").isNotEmpty()
                jsEvalLike = doc.select("script").any { it.html().contains("eval(", ignoreCase = true) }

                // эвристика на фишинг: элементы перекрытия / подмены
                overlayAttempt = doc.select("div[style*='position:fixed']").isNotEmpty() ||
                        doc.select("div[style*='z-index']").isNotEmpty()

                // уведомления / алерты
                notificationInjection = doc.select("script").any { it.html().contains("Notification.requestPermission", true) }

                // признак Instant App (если используется динамическая загрузка через intents)
                instantAppFlag = html.contains("instantapps", true)
            }

            // простая эвристика misuse — если CSP и XFO отсутствуют
            val csp = resp.header("Content-Security-Policy")
            val xfo = resp.header("X-Frame-Options")
            webviewMisuse = when {
                csp.isNullOrEmpty() && xfo.isNullOrEmpty() && hasLoginForm == true -> "suspicious"
                csp.isNullOrEmpty() && hasLoginForm == false -> "possible"
                else -> "unlikely"
            }

        } catch (e: Exception) {
            println("⚠️ HTTP error for $url: ${e.javaClass.simpleName}")
        }

        // 2️⃣ DNS (IP + MX)
        try {
            val host = URI(url).host ?: ""
            if (host.isNotEmpty()) {
                ip = try { InetAddress.getByName(host).hostAddress } catch (_: Exception) { null }

                val lookupMx = Lookup(host, Type.MX)
                val mxRecords = lookupMx.run()?.map { it.rdataToString() }
                if (!mxRecords.isNullOrEmpty()) {
                    hasMx = true
                    mxRecordsJson = mxRecords.joinToString(";")
                } else hasMx = false
            }
        } catch (_: Exception) {}

        // 3️⃣ WHOIS (регистратор и возраст)
        try {
            val host = URI(url).host ?: ""
            if (host.isNotEmpty()) {
                val whois = WhoisClient()
                whois.connect(WhoisClient.DEFAULT_HOST)
                val raw = whois.query(host)
                whois.disconnect()

                registrar = raw.lineSequence()
                    .firstOrNull { it.contains("Registrar", true) }
                    ?.substringAfter(":")?.trim()

                val created = raw.lineSequence()
                    .firstOrNull { it.contains("Creation Date", true) || it.contains("Created", true) }
                    ?.substringAfter(":")?.trim()

                created?.let {
                    try {
                        val parsed = SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(it)
                        parsed?.let { date ->
                            val diff = ((Date().time - date.time) / (1000 * 3600 * 24)).toInt()
                            ageDays = diff
                        }
                    } catch (_: Exception) {}
                }
            }
        } catch (_: Exception) {}

        // 4️⃣ SSL (Issuer + Validity)
        try {
            val host = URI(url).host ?: ""
            if (url.startsWith("https", true) && host.isNotEmpty()) {
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val socket = factory.createSocket(host, 443) as javax.net.ssl.SSLSocket
                socket.startHandshake()
                val certs = socket.session.peerCertificates
                if (certs.isNotEmpty()) {
                    val cert = certs[0] as X509Certificate
                    sslIssuer = cert.issuerDN.name
                    sslValidFrom = cert.notBefore
                    sslValidTo = cert.notAfter
                }
                socket.close()
            }
        } catch (_: Exception) {}

        // 5️⃣ Поддомены
        try {
            val host = URI(url).host ?: ""
            subdomainCount = host.split('.').size - 2
            if (subdomainCount!! < 0) subdomainCount = 0
        } catch (_: Exception) { subdomainCount = 0 }

        // ⚙️ Проверяем: есть ли хоть что-то
        val collected = listOfNotNull(
            statusCode, ip, sslIssuer, registrar, hasLoginForm, hasIframe, jsEvalLike
        ).isNotEmpty()

        return if (collected) {
            ScanResult(
                url = urlIn,
                finalUrl = finalUrl,
                statusCode = statusCode,
                isHttps = url.startsWith("https", true),
                sslIssuer = sslIssuer,
                sslValidFrom = sslValidFrom,
                sslValidTo = sslValidTo,
                ageDays = ageDays,
                registrar = registrar,
                hasMx = hasMx,
                mxRecordsJson = mxRecordsJson,
                ip = ip,
                subdomainCount = subdomainCount,
                hasLoginForm = hasLoginForm,
                hasIframe = hasIframe,
                jsEvalLike = jsEvalLike,
                overlayAttempt = overlayAttempt,
                notificationInjection = notificationInjection,
                webviewMisuse = webviewMisuse,
                instantAppFlag = instantAppFlag
            )
        } else {
            println("⚠️ Ничего не собрано для $urlIn — пропускаем")
            null
        }
    }
}
