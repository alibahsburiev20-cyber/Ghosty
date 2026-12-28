package com.ghosty.bypass

import android.content.Context
import android.content.SharedPreferences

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

    companion object {
        private const val KEY_CONFIG = "selected_config"
        private const val KEY_SUB = "subscription_raw"
        private const val KEY_ANTIDPI = "antidpi_mode"
    }
}
