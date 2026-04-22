package com.example.geturlinfo.data

import androidx.room.Entity
import androidx.room.PrimaryKey
import androidx.room.Index
import com.example.geturlinfo.scanner.ScanResult
import java.util.*

@Entity(
    tableName = "url_features",
    indices = [Index(value = ["url"], unique = true)]
)
data class UrlFeatureEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0,

    val url: String,
    val finalUrl: String?,
    val statusCode: Int?,
    val isHttps: Boolean?,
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
) {
    companion object {
        fun fromScanResult(r: ScanResult): UrlFeatureEntity =
            UrlFeatureEntity(
                url = r.url,
                finalUrl = r.finalUrl,
                statusCode = r.statusCode,
                isHttps = r.isHttps,
                sslIssuer = r.sslIssuer,
                sslValidFrom = r.sslValidFrom,
                sslValidTo = r.sslValidTo,
                ageDays = r.ageDays,
                registrar = r.registrar,
                hasMx = r.hasMx,
                mxRecordsJson = r.mxRecordsJson,
                ip = r.ip,
                subdomainCount = r.subdomainCount,
                hasLoginForm = r.hasLoginForm,
                hasIframe = r.hasIframe,
                jsEvalLike = r.jsEvalLike,
                overlayAttempt = r.overlayAttempt,
                notificationInjection = r.notificationInjection,
                webviewMisuse = r.webviewMisuse,
                instantAppFlag = r.instantAppFlag,
                collectedAt = r.collectedAt
            )
    }
}
