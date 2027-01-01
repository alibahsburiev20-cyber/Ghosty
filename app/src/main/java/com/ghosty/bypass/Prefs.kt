package com.ghosty.bypass

import android.content.Context
import android.content.SharedPreferences
import com.ghosty.bypass.core.PrivacyLevel
import com.ghosty.bypass.core.VpnMode

/** Tiny SharedPreferences wrapper for user-selected state. */
class Prefs(context: Context) {
    private val sp: SharedPreferences = context.getSharedPreferences("ghosty", Context.MODE_PRIVATE)

    var selectedConfigId: String?
        get() = sp.getString(KEY_CONFIG, null)
        set(v) = sp.edit().putString(KEY_CONFIG, v).apply()

    var subscriptionRaw: String?
        get() = sp.getString(KEY_SUB, null)
        set(v) = sp.edit().putString(KEY_SUB, v).apply()

    var antiDpiMode: String
        get() = sp.getString(KEY_ANTIDPI, "balanced") ?: "balanced"
        set(v) = sp.edit().putString(KEY_ANTIDPI, v).apply()

    var vpnMode: VpnMode
        get() = VpnMode.fromKey(sp.getString(KEY_MODE, VpnMode.STANDARD.key) ?: VpnMode.STANDARD.key)
        set(v) = sp.edit().putString(KEY_MODE, v.key).apply()

    var privacyLevel: PrivacyLevel
        get() = PrivacyLevel.fromKey(sp.getString(KEY_PRIVACY, PrivacyLevel.STANDARD.key) ?: PrivacyLevel.STANDARD.key)
        set(v) = sp.edit().putString(KEY_PRIVACY, v.key).apply()

    var autoTrigger: Boolean
        get() = sp.getBoolean(KEY_AUTOTRIGGER, false)
        set(v) = sp.edit().putBoolean(KEY_AUTOTRIGGER, v).apply()

    companion object {
        private const val KEY_CONFIG = "selected_config"
        private const val KEY_SUB = "subscription_raw"
        private const val KEY_ANTIDPI = "antidpi_mode"
        private const val KEY_MODE = "vpn_mode"
        private const val KEY_PRIVACY = "privacy_level"
        private const val KEY_AUTOTRIGGER = "auto_trigger"
    }
}
