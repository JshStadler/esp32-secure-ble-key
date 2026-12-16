package dev.logiclabs.remotekey

/** One live authorization per physical profile across dashboard and widgets.
 * Main-looper only; intentionally never persisted or restored after process death. */
internal object SharedPressQueue {
    enum class Source { APP, WIDGET }
    class Request(val id: String, val source: Source, val deadline: Long, private val cancel: () -> Unit) {
        var dispatched = false
            internal set
        var checking = false
            internal set
        private var scanUsed = false
        // A tap may replace one stalled direct connection. Cancellation, a
        // second tap and receipt recovery must all invalidate the old timer.
        fun scanDelay(now: Long, connectingSince: Long): Long? {
            if (dispatched || scanUsed) return null
            val wait = (connectingSince + 2_500 - now).coerceAtLeast(0)
            return wait.takeIf { deadline - now - it >= 1_000 }
        }
        fun claimScan(now: Long): Long? {
            if (dispatched || scanUsed || deadline - now < 1_000) return null
            scanUsed = true
            return minOf(3_000L, deadline - now)
        }
        fun secondsLeft(now: Long) = ((deadline - now).coerceAtLeast(0) + 999) / 1_000
        internal fun cancelIfPending() { if (!dispatched) cancel() }
    }
    private data class Feedback(val message: String, val expires: Long)
    private val feedback = mutableMapOf<String, Feedback>()
    fun outcome(deviceId: String, now: Long): String? {
        val value = feedback[deviceId] ?: return null
        if (now < value.expires) return value.message
        feedback.remove(deviceId)
        return null
    }
    fun forget(deviceId: String) { feedback.remove(deviceId) }
    private val requests = mutableMapOf<String, Request>()
    private val observers = mutableSetOf<() -> Unit>()
    val busy get() = requests.isNotEmpty()
    operator fun get(deviceId: String) = requests[deviceId]
    fun observe(observer: () -> Unit) { observers.add(observer) }
    fun unobserve(observer: () -> Unit) { observers.remove(observer) }
    private fun changed() { observers.toList().forEach { it() } }
    fun begin(deviceId: String, id: String, source: Source, deadline: Long = 0L, cancel: () -> Unit): Boolean {
        if (deviceId in requests) return false
        forget(deviceId)
        requests[deviceId] = Request(id, source, deadline, cancel)
        changed()
        return true
    }
    fun markDispatched(deviceId: String, id: String): Boolean {
        val request = requests[deviceId]?.takeIf { it.id == id && !it.dispatched } ?: return false
        request.dispatched = true
        changed()
        return true
    }
    fun checking(deviceId: String, id: String) {
        val request = requests[deviceId]?.takeIf { it.id == id && it.dispatched && !it.checking } ?: return
        request.checking = true
        changed()
    }
    fun finish(deviceId: String, id: String, message: String? = null, now: Long = 0L) {
        if (requests[deviceId]?.id != id) return
        if (message != null) {
            val expires = if (message.startsWith("Unable to confirm")) Long.MAX_VALUE else now + 3_000
            feedback[deviceId] = Feedback(message, expires)
        }
        requests.remove(deviceId)
        changed()
    }
    fun cancel(deviceId: String, id: String) {
        requests[deviceId]?.takeIf { it.id == id }?.cancelIfPending()
    }
}
