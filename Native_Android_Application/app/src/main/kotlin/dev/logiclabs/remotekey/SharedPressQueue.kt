package dev.logiclabs.remotekey

/** One live authorization per physical profile across dashboard and widgets.
 * Main-looper only; intentionally never persisted or restored after process death. */
internal object SharedPressQueue {
    enum class Source { APP, WIDGET }
    class Request(val id: String, val source: Source, private val cancel: () -> Unit) {
        var dispatched = false
            internal set
        internal fun cancelIfPending() { if (!dispatched) cancel() }
    }
    private val requests = mutableMapOf<String, Request>()
    private val observers = mutableSetOf<() -> Unit>()
    val busy get() = requests.isNotEmpty()
    operator fun get(deviceId: String) = requests[deviceId]
    fun observe(observer: () -> Unit) { observers.add(observer) }
    fun unobserve(observer: () -> Unit) { observers.remove(observer) }
    private fun changed() { observers.toList().forEach { it() } }
    fun begin(deviceId: String, id: String, source: Source, cancel: () -> Unit): Boolean {
        if (deviceId in requests) return false
        requests[deviceId] = Request(id, source, cancel)
        changed()
        return true
    }
    fun markDispatched(deviceId: String, id: String): Boolean {
        val request = requests[deviceId]?.takeIf { it.id == id && !it.dispatched } ?: return false
        request.dispatched = true
        changed()
        return true
    }
    fun finish(deviceId: String, id: String) {
        if (requests[deviceId]?.id != id) return
        requests.remove(deviceId)
        changed()
    }
    fun cancel(deviceId: String, id: String) {
        requests[deviceId]?.takeIf { it.id == id }?.cancelIfPending()
    }
}
