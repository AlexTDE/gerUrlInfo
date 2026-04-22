package com.example.geturlinfo

import android.os.Bundle
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.lifecycleScope
import com.example.geturlinfo.data.AppDatabase
import com.example.geturlinfo.data.Converters
import com.example.geturlinfo.data.UrlFeatureEntity
import com.example.geturlinfo.scanner.Scanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

class MainActivity : AppCompatActivity() {

    private lateinit var filePathText: TextView
    private lateinit var statusText: TextView
    private lateinit var startIndexInput: EditText
    private lateinit var btnChooseFile: Button
    private lateinit var btnScan: Button
    private lateinit var btnExport: Button
    private lateinit var btnStop: Button
    private var urls: List<String> = emptyList()
    private var isScanning = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        filePathText = findViewById(R.id.filePath)
        statusText = findViewById(R.id.statusText)
        btnChooseFile = findViewById(R.id.btnChooseFile)
        btnScan = findViewById(R.id.btnScan)
        btnExport = findViewById(R.id.btnExport)
        btnStop = findViewById(R.id.btnStop)
        startIndexInput = findViewById(R.id.startIndexInput)

        val dao = AppDatabase.getInstance(applicationContext).urlFeatureDao()

        // Выбор файла
        val filePicker = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == Activity.RESULT_OK) {
                result.data?.data?.let { uri ->
                    filePathText.text = getFileName(uri)
                    lifecycleScope.launch {
                        urls = readUrlsFromFile(uri)
                        Toast.makeText(this@MainActivity, "Загружено ${urls.size} URL", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }

        btnChooseFile.setOnClickListener {
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "text/*"
            }
            filePicker.launch(intent)
        }

        btnScan.setOnClickListener {
            if (urls.isEmpty()) {
                Toast.makeText(this, "Сначала выбери файл с доменами", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }

            // 🧩 безопасно читаем индекс старта
            val startIndexText = startIndexInput.text.toString().trim()
            val startIndex = startIndexText.toIntOrNull()?.minus(1)?.coerceAtLeast(0) ?: 0

            // 🧩 проверка границ
            if (startIndex >= urls.size) {
                Toast.makeText(this, "Номер превышает количество строк (${urls.size})", Toast.LENGTH_LONG).show()
                return@setOnClickListener
            }

            // UI: блокируем старт, активируем стоп
            isScanning = true
            btnScan.isEnabled = false
            btnStop.isEnabled = true

            lifecycleScope.launch {
                var processed = startIndex
                var success = 0
                var failed = 0
                val total = urls.size

                try {
                    for (i in startIndex until total) {
                        if (!isScanning) break

                        val domain = urls[i].trim()
                        if (domain.isEmpty()) continue

                        val normalizedUrl = Scanner.normalizeUrl(domain)
                        val result = withContext(Dispatchers.IO) { Scanner.scanUrl(normalizedUrl) }

                        if (result != null) {
                            withContext(Dispatchers.IO) {
                                dao.insert(UrlFeatureEntity.fromScanResult(result))
                            }
                            success++
                        } else failed++

                        processed++
                        withContext(Dispatchers.Main) {
                            val percent = processed * 100 / total
                            statusText.text =
                                "Обработано: $processed из $total ($percent%) — Успешно: $success, Ошибок: $failed"
                        }
                    }
                } catch (e: Exception) {
                    e.printStackTrace()
                    withContext(Dispatchers.Main) {
                        Toast.makeText(
                            this@MainActivity,
                            "Ошибка во время сканирования: ${e.message}",
                            Toast.LENGTH_LONG
                        ).show()
                    }
                } finally {
                    // 🧩 гарантируем, что кнопки вернутся в нормальное состояние
                    withContext(Dispatchers.Main) {
                        isScanning = false
                        btnScan.isEnabled = true
                        btnStop.isEnabled = false
                    }
                }
            }
        }

        btnStop.setOnClickListener {
            if (isScanning) {
                isScanning = false
                Toast.makeText(this, "Сканирование остановлено", Toast.LENGTH_SHORT).show()
            }
        }

        // Экспорт в CSV
        btnExport.setOnClickListener {
            lifecycleScope.launch {
                val data = dao.getAll()
                if (data.isEmpty()) {
                    Toast.makeText(this@MainActivity, "Нет данных для экспорта", Toast.LENGTH_SHORT).show()
                    return@launch
                }

                val converter = Converters()

                val csvHeader = listOf(
                    "url", "finalUrl", "statusCode", "isHttps",
                    "sslIssuer", "sslValidFrom", "sslValidTo",
                    "ageDays", "registrar",
                    "hasMx", "mxRecordsJson", "ip",
                    "subdomainCount",
                    "hasLoginForm", "hasIframe", "jsEvalLike",
                    "overlayAttempt", "notificationInjection",
                    "webviewMisuse", "instantAppFlag", "collectedAt"
                )

                val csv = buildString {
                    append(csvHeader.joinToString(",")).append("\n")

                    for (r in data) {
                        appendLine(
                            listOf(
                                r.url,
                                r.finalUrl ?: "",
                                r.statusCode ?: "",
                                r.isHttps ?: "",
                                r.sslIssuer ?: "",
                                converter.formatDate(r.sslValidFrom),
                                converter.formatDate(r.sslValidTo),
                                r.ageDays ?: "",
                                r.registrar ?: "",
                                r.hasMx ?: "",
                                r.mxRecordsJson ?: "",
                                r.ip ?: "",
                                r.subdomainCount ?: "",
                                r.hasLoginForm ?: "",
                                r.hasIframe ?: "",
                                r.jsEvalLike ?: "",
                                r.overlayAttempt ?: "",
                                r.notificationInjection ?: "",
                                r.webviewMisuse ?: "",
                                r.instantAppFlag ?: "",
                                converter.formatTimestamp(r.collectedAt)
                            ).joinToString(",")
                        )
                    }
                }

                val file = File(getExternalFilesDir(null), "phish_data.csv")
                withContext(Dispatchers.IO) {
                    file.writeText(csv, Charsets.UTF_8)
                }

                Toast.makeText(
                    this@MainActivity,
                    "CSV сохранён: ${file.absolutePath}",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    private fun getFileName(uri: Uri): String {
        var name = "unknown"
        contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (cursor.moveToFirst() && nameIndex != -1)
                name = cursor.getString(nameIndex)
        }
        return name
    }

    private suspend fun readUrlsFromFile(uri: Uri): List<String> = withContext(Dispatchers.IO) {
        val inputStream = contentResolver.openInputStream(uri) ?: return@withContext emptyList()
        val reader = BufferedReader(InputStreamReader(inputStream))
        val lines = reader.readLines()
        inputStream.close()

        // очистка каждой строки: удаляем числа, запятые, пробелы и лишние символы
        val cleaned = lines.mapNotNull { line ->
            val raw = line.trim()
            if (raw.isEmpty()) return@mapNotNull null

            // возможные разделители — запятая, табуляция, пробел
            val parts = raw.split(',', '\t', ' ')
                .map { it.trim() }
                .filter { it.isNotEmpty() }

            // если в строке несколько частей, ищем ту, что похожа на домен
            val domain = parts.find { it.contains('.') && !it.any { ch -> ch.isDigit() && it.indexOf('.') > 0 && !it.startsWith("www") } }

            domain
        }.filter { it.isNotEmpty() }

        println("Загружено ${cleaned.size} доменов после очистки.")
        cleaned
    }
}