package com.ghosty.bypass

import android.os.Build

/**
 * Loads the hev-socks5-tunnel native library shipped inside the APK.
 *
 * The library (`libhev-socks5-tunnel.so`) is bundled in `jniLibs/` and extracted
 * by the system to the app's native library dir. It is loaded once with
 * [System.loadLibrary]; when it loads, its JNI_OnLoad registers the natives to
 * hev.htproxy.TProxyService (see that class).
 *
 * Loading via System.loadLibrary (rather than downloading an AAR at runtime)
 * means the forwarder is always present in the APK — no network needed at
 * connect time, which removes a major source of "VPN turns on then drops".
 */
object HevLoader {
    private const val LIB_NAME = "hev-socks5-tunnel"

    @Volatile
    private var loaded: Boolean = false

    /** Ensure the native library is loaded. Returns true once loaded. */
    fun ensureLoaded(): Boolean {
        if (loaded) return true
        runCatching { System.loadLibrary(LIB_NAME) }
            .onFailure { e ->
                e.printStackTrace()
                throw RuntimeException("Не удалось загрузить форвардер туннеля: ${e.message}", e)
            }
        loaded = true
        return true
    }

    /** Kept for ABI diagnostics; not required for loadLibrary (the system picks the right ABI). */
    fun currentAbi(): String = when {
        Build.SUPPORTED_ABIS.contains("arm64-v8a") -> "arm64-v8a"
        Build.SUPPORTED_ABIS.contains("armeabi-v7a") -> "armeabi-v7a"
        Build.SUPPORTED_ABIS.contains("x86_64") -> "x86_64"
        Build.SUPPORTED_ABIS.contains("x86") -> "x86"
        else -> "arm64-v8a"
    }
}
