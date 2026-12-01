package dev.logiclabs.remotekey

/** Main-looper handoff and display state; no credentials or command authorizations. */
internal object BackgroundDeviceConnections {
    data class Snapshot(val message: String, val connected: Boolean, val ready: Boolean)
    private data class AppClient(val canYield: () -> Boolean, val release: () -> Unit)
    private val appClients = mutableMapOf<String, MutableMap<String, AppClient>>()
    private val snapshots = mutableMapOf<String, Snapshot>()
    private val observers = mutableSetOf<() -> Unit>()
    operator fun get(id: String) = snapshots[id]
    fun observe(observer: () -> Unit) { observers.add(observer) }
    fun unobserve(observer: () -> Unit) { observers.remove(observer) }
    private fun changed() { observers.toList().forEach { it() } }
    fun publish(id: String, value: Snapshot) { snapshots[id] = value; changed() }
    fun remove(id: String) { if (snapshots.remove(id) != null) changed() }
    fun registerAppClient(id: String, owner: String, canYield: () -> Boolean, release: () -> Unit) {
        appClients.getOrPut(id) { mutableMapOf() }[owner] = AppClient(canYield, release)
    }
    fun unregisterAppClient(id: String, owner: String) {
        appClients[id]?.let { it.remove(owner); if (it.isEmpty()) appClients.remove(id) }
    }
    fun acquire(id: String): Boolean {
        val owners = appClients[id]?.values?.toList().orEmpty()
        if (owners.any { !it.canYield() }) return false
        owners.forEach { it.release() }
        return true
    }
}
