package com.ghosty.bypass

import android.content.Intent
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

    private fun toggleConnection() {
        val intent = Intent(this, GhostyVpnService::class.java)
        if (GhostyVpnService.running) {
            stopService(intent)
            statusText.text = "Отключено"
            connectBtn.setText(R.string.connect)
        } else {
            startForegroundService(intent)
            statusText.text = "Подключение…"
            connectBtn.setText(R.string.disconnect)
        }
    }
}
