package com.ghosty.bypass.core

/**
 * Decides whether a given destination should go through the proxy or directly.
 *
 * Default policy mirrors the "white-list" behaviour used in RU circumvention
 * clients: traffic to Russian domains goes direct (so banking / Gosuslugi /
 * local services keep working), everything else is tunneled.
 */
object RouteSelector {
    private val RU_SUFFIXES = listOf(".ru", ".su", ".rf", ".ru.")

    fun shouldProxy(domain: String, extraRu: Set<String> = emptySet()): Boolean {
        val d = domain.lowercase().removeSuffix(".")
        if (d in extraRu) return false
        if (RU_SUFFIXES.any { d == it.trim('.') || d.endsWith(it) }) return false
        return true
    }
}
