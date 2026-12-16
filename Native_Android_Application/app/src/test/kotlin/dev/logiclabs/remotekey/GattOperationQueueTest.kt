package dev.logiclabs.remotekey

import org.junit.Assert.*
import org.junit.Test

class GattOperationQueueTest {
    private class Rig {
        val timers = mutableListOf<() -> Unit>()
        val failures = mutableListOf<String>()
        val starts = mutableListOf<String>()
        var idles = 0
        val queue = GattOperationQueue({ _, f -> timers.add(f); { timers.remove(f); Unit } }, failures::add, { idles++ })
        fun add(name: String, accepted: Boolean = true, done: () -> Unit = {}) =
            queue.enqueue(name, { starts.add(name); accepted }, done = done)
    }
    @Test fun waitsForWriteCallbackBeforeSendingQueuedPress() {
        val r = Rig()
        r.add("auth"); r.add("press")
        assertEquals(listOf("auth"), r.starts)
        assertFalse(r.queue.complete("stale-read", true))
        r.queue.complete("auth", true)
        assertEquals(listOf("auth", "press"), r.starts)
        r.queue.complete("press", true)
        assertFalse(r.queue.busy)
        assertTrue(r.timers.isEmpty())
    }
    @Test fun enqueueRejectionAndMissingCallbackTerminateAttemptWithoutReplayingPress() {
        val r = Rig()
        r.add("press", false)
        assertEquals(1, r.failures.size)
        assertFalse(r.queue.busy)
        r.add("press"); r.add("read")
        r.timers.single().invoke()
        assertEquals(2, r.failures.size)
        assertEquals(listOf("press", "press"), r.starts)
        assertFalse(r.queue.complete("press", true))
    }
    @Test fun oldTimeoutCannotCancelReplacementRequest() {
        val r = Rig()
        r.add("read")
        val stale = r.timers.single()
        r.queue.clear()
        r.add("read")
        stale()
        assertTrue(r.queue.busy)
        assertTrue(r.failures.isEmpty())
    }
    @Test fun completionCanEnqueueNextStageAndSynchronousCompletionDoesNotLeaveTimer() {
        val r = Rig()
        r.add("discover", done = { r.add("subscribe") })
        r.queue.complete("discover", true)
        assertEquals(listOf("discover", "subscribe"), r.starts)
        r.queue.complete("subscribe", true)
        r.queue.enqueue("sync", { r.queue.complete("sync", true); true })
        assertFalse(r.queue.busy)
        assertTrue(r.timers.isEmpty())
    }
    @Test fun failedCallbackDiscardsQueuedActions() {
        val r = Rig()
        r.add("read"); r.add("press")
        r.queue.complete("read", false)
        assertEquals(listOf("read"), r.starts)
        assertEquals(1, r.failures.size)
    }
    @Test fun receiptSubscriptionRejectionCanReadButTimeoutRequiresNewLink() {
        for (timeout in listOf(false, true)) {
            val r = Rig()
            var readMode = false
            r.queue.enqueue("receipt", { true }, onFailure = { readMode = true }, fatalTimeout = true)
            r.add("identity")
            if (timeout) r.timers.single().invoke() else r.queue.complete("receipt", false)
            assertEquals(!timeout, readMode)
            assertEquals(!timeout, r.starts.contains("identity"))
            assertEquals(timeout, r.failures.isNotEmpty())
            assertFalse(r.queue.complete("receipt", true))
        }
    }

    @Test fun optionalTimeoutReleasesPressAndLateCallbackCannotCompleteIt() {
        val r = Rig()
        val errors = mutableListOf<String>()
        r.queue.enqueue("live", { true }, onFailure = errors::add) { fail("No callback") }
        r.add("press")
        val timeout = r.timers.single()
        timeout()
        assertEquals(listOf("press"), r.starts)
        assertFalse(r.queue.complete("live", true))
        timeout()
        assertEquals(1, errors.size)
        assertTrue(r.failures.isEmpty())
        assertTrue(r.queue.complete("press", true))
        assertTrue(r.timers.isEmpty())
    }

    @Test fun optionalSetupExceptionsLeaveQueueIdleAndRequiredOperationsRemainFatal() {
        val r = Rig()
        val errors = mutableListOf<String>()
        r.queue.enqueue("live", { error("local failure") }, onFailure = errors::add)
        assertEquals(1, errors.size)
        assertEquals(1, r.idles)
        assertTrue(r.timers.isEmpty())
        r.add("required subscription")
        r.queue.complete("required subscription", false)
        assertEquals(1, r.failures.size)
    }
}
