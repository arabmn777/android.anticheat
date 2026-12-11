package com.mobileguard.ff

import android.app.Activity
import android.os.Bundle
import android.content.pm.PackageManager
import android.widget.*
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import kotlin.concurrent.thread

class MainActivity : Activity() {
    // Замени на HTTPS-адрес своего сервера.
    private val SERVER_BASE_URL = "https://android-anticheat.onrender.com"
    private val games = listOf(
        "com.dts.freefireth" to "Free Fire",
        "com.dts.freefiremax" to "Free Fire MAX"
    )
    private val markers = listOf(
        // Инструменты изменения игровых данных
        "gameguardian", "game guardian", "gamekiller", "game killer",
        "gamecih", "cheat engine", "lucky patcher", "luckypatcher",
        "sb game hacker", "game hacker",

        // Фреймворки и внедрение кода
        "xposed", "lsposed", "edxposed", "virtualxposed",
        "frida", "substrate", "zygisk", "riru",
        "magisk", "kernelsu",

        // Виртуализация и модификация приложений
        "virtualapp", "parallel space", "virtual master",
        "app cloner", "apk editor", "mt manager"
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 44, 32, 32)
        }
        box.addView(TextView(this).apply { text = "MobileGuard FF"; textSize = 26f })
        box.addView(TextView(this).apply {
            text = "Проверка доступных сведений об установленных приложениях. Это не гарантирует обнаружение всех читов. Отчёт отправится администратору только после согласия."
            textSize = 16f
        })
        val token = EditText(this).apply { hint = "Токен проверки"; maxLines = 1 }
        val consent = CheckBox(this).apply {
            text = "Согласен отправить сведения об установленных приложениях и игре администратору"
        }
        val button = Button(this).apply { text = "Проверить устройство" }
        val status = TextView(this).apply { text = "Поддерживаются Free Fire и Free Fire MAX." }
        box.addView(token); box.addView(consent); box.addView(button); box.addView(status)
        setContentView(box)

        button.setOnClickListener {
            if (!consent.isChecked) { status.text = "Сначала подтверди согласие."; return@setOnClickListener }
            if (token.text.isBlank()) { status.text = "Введи токен проверки."; return@setOnClickListener }
            button.isEnabled = false
            status.text = "Проверяем доступные сведения…"
            thread {
                try {
                    val ok = send(buildReport(token.text.toString().trim()))
                    runOnUiThread {
                        status.text = if (ok) "Отчёт отправлен." else "Не удалось отправить отчёт. Проверь сервер и токен."
                        button.isEnabled = true
                    }
                } catch (e: Exception) {
                    runOnUiThread {
                        status.text = "Ошибка: ${e.message ?: "неизвестная ошибка"}"
                        button.isEnabled = true
                    }
                }
            }
        }
    }

    private fun getGameSignatureSha256(packageName: String): String? {
        return try {
            val info = if (android.os.Build.VERSION.SDK_INT >= 28) {
                packageManager.getPackageInfo(
                    packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(
                    packageName,
                    PackageManager.GET_SIGNATURES
                )
            }

            val signatures = if (android.os.Build.VERSION.SDK_INT >= 28) {
                info.signingInfo?.apkContentsSigners
            } else {
                @Suppress("DEPRECATION")
                info.signatures
            }

            signatures?.firstOrNull()?.let { signature ->
                val digest = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(signature.toByteArray())
                digest.joinToString("") { "%02X".format(it) }
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun buildReport(token: String): JSONObject {
        val pm = packageManager
        val installed = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        val apps = JSONArray()
        val flags = JSONArray()
        for (app in installed) {
            val pkg = app.packageName ?: continue
            val label = try { pm.getApplicationLabel(app).toString() } catch (_: Exception) { "" }
            apps.put(JSONObject().put("package", pkg).put("label", label))
            val matched = markers.filter { "$pkg $label".lowercase().contains(it) }

            val highRisk = setOf(
                "gameguardian", "game guardian", "gamekiller",
                "game killer", "gamecih", "cheat engine",
                "sb game hacker", "game hacker"
            )
            val mediumRisk = setOf(
                "xposed", "lsposed", "edxposed",
                "frida", "substrate", "virtualxposed",
                "lucky patcher", "luckypatcher"
            )

            if (matched.isNotEmpty()) {
                val risk = when {
                    matched.any { it in highRisk } -> "high"
                    matched.any { it in mediumRisk } -> "medium"
                    else -> "info"
                }

                flags.put(JSONObject()
                    .put("package", pkg)
                    .put("label", label)
                    .put("matched_markers", JSONArray(matched))
                    .put("risk_level", risk))
            }
        }
        val gameResults = JSONArray()
        for ((pkg, name) in games) {
            val info = try { pm.getPackageInfo(pkg, 0) } catch (_: Exception) { null }
            val item = JSONObject().put("name", name).put("package", pkg).put("installed", info != null)
            if (info != null) {
                item.put("version_name", info.versionName ?: "unknown")
                item.put("version_code", if (android.os.Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong())

                val signatureHash = getGameSignatureSha256(pkg)
                item.put("signature_sha256", signatureHash ?: JSONObject.NULL)
            }
            gameResults.put(item)
        }
        return JSONObject()
            .put("token", token)
            .put("device", JSONObject()
                .put("manufacturer", android.os.Build.MANUFACTURER)
                .put("model", android.os.Build.MODEL)
                .put("android_release", android.os.Build.VERSION.RELEASE)
                .put("sdk", android.os.Build.VERSION.SDK_INT))
            .put("games", gameResults)
            .put("installed_app_count", installed.size)
            .put("installed_apps", apps)
            .put("heuristic_flags", flags)
            .put("scanner_version", "0.1.0")
            .put("limitations", "Package name/label heuristics only; not proof of cheating; no private app data or game memory access.")
    }

    private fun send(report: JSONObject): Boolean {
        val conn = URL("$SERVER_BASE_URL/api/mobile-report").openConnection() as HttpURLConnection
        return try {
            conn.requestMethod = "POST"
            conn.connectTimeout = 15000
            conn.readTimeout = 15000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            conn.outputStream.use { it.write(report.toString().toByteArray(Charsets.UTF_8)) }
            conn.responseCode in 200..299
        } finally { conn.disconnect() }
    }
}
