package com.ghosty.bypass.core

/**
 * Picks the best available node and rotates away from failing ones.
 * Pure logic, JVM-testable.
 */
class ConfigScheduler(private val configs: List<ProxyConfig>) {
    private val latencyMs = configs.associate { it.id to Long.MAX_VALUE }.toMutableMap()
    private val failed = mutableSetOf<String>()

    fun reportLatency(id: String, ms: Long) {
        latencyMs[id] = ms
        failed.remove(id)
    }

    fun markFailure(id: String) {
        failed.add(id)
        latencyMs[id] = Long.MAX_VALUE
    }

    fun pickBest(): ProxyConfig? =
        configs.filter { it.id !in failed }
            .minByOrNull { latencyMs[it.id] ?: Long.MAX_VALUE }

    fun rotate(current: ProxyConfig?): ProxyConfig? {
        current?.let { markFailure(it.id) }
        return pickBest()
    }
}
