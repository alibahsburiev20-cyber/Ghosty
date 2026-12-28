package com.ghosty.bypass.core

/**
 * Anti-DPI tunables. These map onto the fragmentation / padding / fronting
 * options that help a connection survive TSPU deep-packet inspection.
 */
data class AntiDpiSettings(
    val fragment: Boolean,
    val fragmentSize: Int,
    val tlsFragment: Boolean,
    val padding: Boolean,
    val meek: Boolean
) {
    fun toMap(): Map<String, Any> = mapOf(
        "fragment" to fragment,
        "fragment_size" to fragmentSize,
        "tls_fragment" to tlsFragment,
        "padding" to padding,
        "meek" to meek
    )
}

object AntiDpiConfig {
    fun aggressive(): AntiDpiSettings = AntiDpiSettings(
        fragment = true, fragmentSize = 100, tlsFragment = true, padding = true, meek = false
    )

    fun balanced(): AntiDpiSettings = AntiDpiSettings(
        fragment = true, fragmentSize = 200, tlsFragment = false, padding = true, meek = false
    )

    fun off(): AntiDpiSettings = AntiDpiSettings(
        fragment = false, fragmentSize = 0, tlsFragment = false, padding = false, meek = false
    )
}
