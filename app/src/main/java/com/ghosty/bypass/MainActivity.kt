package com.ghosty.bypass

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.ghosty.bypass.core.ProxyConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : AppCompatActivity() {
    private lateinit var statusText: TextView
    private lateinit var connectBtn: Button
    private lateinit var refreshBtn: Button
    private lateinit var listText: TextView
    private var configs: List<ProxyConfig> = emptyList()
    private var pendingConnect: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        setTheme(R.style.Theme_Ghosty)
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        statusText = findViewById(R.id.statusText)
        connectBtn = findViewById(R.id.connectBtn)
        refreshBtn = findViewById(R.id.refreshBtn)
        listText = findViewById(R.id.listText)

        refreshBtn.setOnClickListener { loadConfigs() }
        connectBtn.setOnClickListener { toggleConnection() }
        loadConfigs()
    }

    override fun onResume() {
        super.onResume()
        // Show tunnel state and any connection error reported by the service.
        GhostyVpnService.statusListener = { isRunning, error ->
            // Progress messages (no error yet) — show as-is while probing.
            val progress = error != null && error.startsWith("Проверка")
            if (progress) {
                statusText.text = error
            } else if (error != null) {
                statusText.text = "Ошибка: $error"
                connectBtn.setText(R.string.connect)
            } else if (isRunning) {
                statusText.text = "Туннель активен"
                connectBtn.setText(R.string.disconnect)
            } else if (!pendingConnect) {
                statusText.text = "Отключено"
                connectBtn.setText(R.string.connect)
            }
        }
        if (GhostyVpnService.running) {
            statusText.text = "Туннель активен"
            connectBtn.setText(R.string.disconnect)
        }
    }

    override fun onPause() {
        GhostyVpnService.statusListener = null
        super.onPause()
    }

    private fun toggleConnection() {
        if (GhostyVpnService.running) {
            stopService(Intent(this, GhostyVpnService::class.java))
            statusText.text = "Отключено"
            connectBtn.setText(R.string.connect)
            return
        }
        // Key step: request VPN consent before starting the service.
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            pendingConnect = true
            statusText.text = "Запрос разрешения VPN…"
            startActivityForResult(prepare, VPN_REQUEST_CODE)
        } else {
            startGhosty()
        }
    }

    private fun startGhosty() {
        startForegroundService(Intent(this, GhostyVpnService::class.java))
        pendingConnect = false
        statusText.text = "Подключение…"
        connectBtn.setText(R.string.disconnect)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQUEST_CODE) {
            if (resultCode == RESULT_OK) {
                startGhosty()
            } else {
                pendingConnect = false
                statusText.text = "Разрешение VPN не дано"
                connectBtn.setText(R.string.connect)
            }
        }
    }

    private fun loadConfigs() {
        statusText.text = "Обновление списка узлов…"
        CoroutineScope(Dispatchers.IO).launch {
            runCatching { SubscriptionManager.fetch() }.onSuccess { list ->
                configs = list
                val prefs = Prefs(this@MainActivity)
                if (prefs.selectedConfigId == null && list.isNotEmpty()) {
                    prefs.selectedConfigId = list.first().id
                }
                prefs.subscriptionRaw = list.joinToString("\n") { it.raw }
                withContext(Dispatchers.Main) {
                    statusText.text = "Готово: ${list.size} узлов"
                    listText.text = list.joinToString("\n") { "• ${it.name} (${it.protocol})" }
                }
            }.onFailure {
                withContext(Dispatchers.Main) {
                    statusText.text = "Ошибка: ${it.message}"
                }
            }
        }
    }

    private companion object {
        const val VPN_REQUEST_CODE = 1234
    }
}
