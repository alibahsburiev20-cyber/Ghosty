package com.ghosty.bypass

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CompoundButton
import android.widget.Spinner
import android.widget.Switch
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import com.ghosty.bypass.core.PrivacyLevel
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.SubscriptionParser
import com.ghosty.bypass.core.VpnMode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {
    private lateinit var statusText: TextView
    private lateinit var connectBtn: Button
    private lateinit var refreshBtn: Button
    private lateinit var listText: TextView
    private lateinit var modeSpinner: Spinner
    private lateinit var privacySpinner: Spinner
    private lateinit var autoTriggerSwitch: Switch
    private var autoTrigger: AutoTrigger? = null
    private var configs: List<ProxyConfig> = emptyList()
    private var pendingConnect: Boolean = false
    private var refreshing: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        setTheme(R.style.Theme_Ghosty)
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        statusText = findViewById(R.id.statusText)
        connectBtn = findViewById(R.id.connectBtn)
        refreshBtn = findViewById(R.id.refreshBtn)
        listText = findViewById(R.id.listText)
        modeSpinner = findViewById(R.id.modeSpinner)
        privacySpinner = findViewById(R.id.privacySpinner)
        refreshBtn.setOnClickListener { refresh() }
        connectBtn.setOnClickListener { toggleConnection() }
        listText.setOnClickListener { chooseNode() }

        // Mode selector — the app's three "sections".
        @Suppress("DEPRECATION")
        modeSpinner.adapter = ArrayAdapter.createFromResource(
            this, R.array.mode_labels, android.R.layout.simple_spinner_item
        ).also {
            it.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        }
        modeSpinner.setSelection(
            VpnMode.entries.indexOfFirst { it.key == Prefs(this).vpnMode.key }.coerceAtLeast(0)
        )
        modeSpinner.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: android.view.View?, position: Int, id: Long) {
                Prefs(this@MainActivity).vpnMode = VpnMode.entries[position]
            }
            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) {}
        }

        // Privacy (шифратор) selector.
        @Suppress("DEPRECATION")
        privacySpinner.adapter = ArrayAdapter.createFromResource(
            this, R.array.privacy_labels, android.R.layout.simple_spinner_item
        ).also {
            it.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        }
        privacySpinner.setSelection(
            PrivacyLevel.entries.indexOfFirst { it.key == Prefs(this).privacyLevel.key }.coerceAtLeast(0)
        )
        privacySpinner.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: android.view.View?, position: Int, id: Long) {
                Prefs(this@MainActivity).privacyLevel = PrivacyLevel.entries[position]
            }
            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) {}
        }

        // Auto-enable the VPN when a restricted/slow network is detected.
        autoTriggerSwitch = findViewById(R.id.autoTriggerSwitch)
        autoTriggerSwitch.isChecked = Prefs(this).autoTrigger
        autoTriggerSwitch.setOnCheckedChangeListener { button: CompoundButton, isChecked: Boolean ->
            Prefs(this).autoTrigger = isChecked
            if (isChecked) {
                autoTrigger?.stop()
                autoTrigger = AutoTrigger(applicationContext).also { it.start() }
            } else {
                autoTrigger?.stop()
                autoTrigger = null
            }
        }
        if (Prefs(this).autoTrigger) {
            autoTrigger = AutoTrigger(applicationContext).also { it.start() }
        }
        // Keep the working-server list fresh in the background, even when the app is closed.
        runCatching { ServerRefreshScheduler.schedule(this) }

        // Servers checked earlier are usable at once; a new scan runs only on request.
        val saved = SubscriptionParser.parse(Prefs(this).subscriptionRaw ?: "")
        showNodes(saved)
        if (saved.isEmpty()) refresh()
        else statusText.text = "Готово: ${saved.size} серверов. Нажмите «Подключить»"
    }

    override fun onResume() {
        super.onResume()
        GhostyVpnService.statusListener = { isRunning, error ->
            // The service reports from a background thread; views may only be touched on the main one.
            runOnUiThread { showStatus(isRunning, error) }
        }
        if (GhostyVpnService.active || GhostyVpnService.statusError != null) {
            showStatus(GhostyVpnService.running, GhostyVpnService.statusError)
        }
    }

    override fun onPause() {
        GhostyVpnService.statusListener = null
        super.onPause()
    }

    private fun showStatus(isRunning: Boolean, error: String?) {
        val progress = error != null && error.startsWith("Проверка")
        statusText.text = when {
            progress -> error
            error != null -> "Ошибка: $error"
            isRunning -> "Туннель активен — ${Prefs(this).vpnMode.label}"
            else -> "Отключено"
        }
        if (isRunning || progress) connectBtn.setText(R.string.disconnect)
        else connectBtn.setText(R.string.connect)
    }

    private fun toggleConnection() {
        if (GhostyVpnService.active) {
            startService(Intent(this, GhostyVpnService::class.java).setAction(GhostyVpnService.ACTION_STOP))
            statusText.text = "Отключено"
            connectBtn.setText(R.string.connect)
            return
        }
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            pendingConnect = true
            statusText.text = "Запрос разрешения VPN…"
            startActivityForResult(prepare, VPN_REQUEST_CODE)
        } else startGhosty()
    }

    private fun startGhosty() {
        pendingConnect = false
        statusText.text = "Подключение…"
        connectBtn.setText(R.string.disconnect)
        startForegroundService(Intent(this, GhostyVpnService::class.java))
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQUEST_CODE && pendingConnect) {
            if (resultCode == RESULT_OK) startGhosty() else {
                pendingConnect = false
                statusText.text = "Разрешение VPN не дано"
                connectBtn.setText(R.string.connect)
            }
        }
    }

    private fun refresh() {
        if (refreshing) return
        refreshing = true
        refreshBtn.isEnabled = false
        setScanStatus("Загружаю списки серверов…")
        CoroutineScope(Dispatchers.IO).launch {
            var message = "Не удалось проверить серверы"
            try {
                val prefs = Prefs(applicationContext)
                var all = runCatching { SubscriptionManager.fetch() }.getOrDefault(emptyList())
                if (all.isEmpty()) all = loadEmbeddedNodes()
                runOnUiThread { setScanStatus("Проверяю ${all.size} серверов…") }

                val found = NodeProber.probeWorking(
                    applicationContext, all, prefs.privacyLevel
                ) { partial ->
                    prefs.subscriptionRaw = partial.joinToString("\n") { it.raw }
                    runOnUiThread {
                        showNodes(partial)
                        setScanStatus("Найдено рабочих: ${partial.size}. Уже можно подключаться")
                    }
                }
                // An empty result keeps the previously saved servers.
                message = if (found.isEmpty()) "Рабочих серверов не найдено"
                else "Готово: ${found.size} рабочих серверов"
            } catch (e: Exception) {
                e.printStackTrace()
            } finally {
                runOnUiThread {
                    refreshing = false
                    refreshBtn.isEnabled = true
                    setScanStatus(message)
                }
            }
        }
    }

    /** Scan progress must not hide the state of a running connection. */
    private fun setScanStatus(text: String) {
        if (!GhostyVpnService.active) statusText.text = text
    }

    private fun showNodes(nodes: List<ProxyConfig>) {
        configs = nodes
        connectBtn.isEnabled = nodes.isNotEmpty() || GhostyVpnService.active
        listText.text = if (nodes.isEmpty()) ""
        else "Нажмите на список, чтобы выбрать сервер\n\n" +
            nodes.joinToString("\n") { "✓ ${it.name} (${it.protocol})" }
    }

    private fun chooseNode() {
        val shown = configs
        if (shown.isEmpty()) return
        val items = (listOf("Авто (самый быстрый)") + shown.map { it.name }).toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Сервер")
            .setItems(items) { _, which ->
                Prefs(this).selectedConfigId = if (which == 0) null else shown[which - 1].id
                statusText.text = if (GhostyVpnService.active) "Переподключитесь, чтобы сменить сервер"
                else "Выбрано: ${items[which]}"
            }
            .show()
    }

    private fun loadEmbeddedNodes(): List<ProxyConfig> = runCatching {
        val text = assets.open("nodes.txt").bufferedReader().use { it.readText() }
        SubscriptionParser.parse(text)
    }.getOrDefault(emptyList())

    private companion object {
        const val VPN_REQUEST_CODE = 1234
    }
}
