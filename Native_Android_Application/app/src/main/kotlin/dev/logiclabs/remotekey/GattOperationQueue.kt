package dev.logiclabs.remotekey

/** One ATT request at a time. Call exclusively from the client's dispatcher. */
internal class GattOperationQueue(
    private val schedule: (Long, () -> Unit) -> (() -> Unit),
    private val failed: (String) -> Unit,
    private val idle: () -> Unit,
) {
    private data class Request(
        val name: String, val start: () -> Boolean, val done: () -> Unit,
        val onFailure: ((String) -> Unit)?, val fatalTimeout: Boolean,
    )
    private val pending = ArrayDeque<Request>()
    private var active: Request? = null
    private var cancelTimeout: (() -> Unit)? = null
    val busy get() = active != null || pending.isNotEmpty()

    fun contains(name: String) = active?.name == name || pending.any { it.name == name }

    // Only optional, one-shot operations may recover locally. Their names must
    // not be reused on this link, so late callbacks cannot finish a new request.
    fun enqueue(name: String, start: () -> Boolean, onFailure: ((String) -> Unit)? = null,
                fatalTimeout: Boolean = false, done: () -> Unit = {}) {
        pending.addLast(Request(name, start, done, onFailure, fatalTimeout))
        drain()
    }

    fun complete(name: String, success: Boolean): Boolean {
        val request = active ?: return false
        if (request.name != name) return false
        finish(request, if (success) null else "$name callback failed")
        return true
    }

    private fun finish(request: Request, error: String?, timeout: Boolean = false) {
        if (active !== request) return
        cancelTimeout?.invoke()
        cancelTimeout = null
        active = null
        when {
            error == null -> request.done()
            request.onFailure != null && !(timeout && request.fatalTimeout) -> request.onFailure.invoke(error)
            else -> {
                pending.clear()
                failed(error)
                return
            }
        }
        drain()
    }

    fun clear() {
        cancelTimeout?.invoke()
        cancelTimeout = null
        active = null
        pending.clear()
    }

    private fun drain() {
        if (active != null) return
        val request = pending.removeFirstOrNull() ?: return idle()
        active = request
        // Arm before starting: fake transports (and some callback adapters) can
        // complete synchronously. The timeout belongs to this exact request.
        cancelTimeout = schedule(if (request.onFailure == null) 6_000 else 1_500) {
            finish(request, "${request.name} callback timed out", timeout = true)
        }
        val accepted = runCatching { request.start() }.getOrDefault(false)
        if (!accepted) finish(request, "${request.name} was not accepted by Android")
    }
}
