package dev.logiclabs.remotekey

import org.junit.Assert.*
import org.junit.Test

class SharedPressQueueTest {
    @Test fun staleRepliesCannotTakeOverANewerRequest() {
        val device = "feedback-check"
        try {
            assertTrue(SharedPressQueue.begin(device, "old", SharedPressQueue.Source.APP, 9999) {})
            SharedPressQueue.finish(device, "old", "Pressed", 100)
            assertEquals("Pressed", SharedPressQueue.outcome(device, 3_099))
            assertNull(SharedPressQueue.outcome(device, 3_100))
            assertTrue(SharedPressQueue.begin(device, "new", SharedPressQueue.Source.WIDGET, 10_000) {})
            SharedPressQueue.finish(device, "old", "Unable to confirm", 4_000)
            assertNull(SharedPressQueue.outcome(device, 4_000))
            assertEquals(6L, SharedPressQueue[device]!!.secondsLeft(4_001))
            assertEquals(0L, SharedPressQueue[device]!!.secondsLeft(10_001))
            SharedPressQueue.checking(device, "new")
            assertFalse(SharedPressQueue[device]!!.checking)
        } finally {
            SharedPressQueue.finish(device, "new")
            SharedPressQueue.forget(device)
        }
    }

    @Test fun bothSurfacesShareOneSlotAndStaleActionsCannotAffectANewerPress() {
        val device = "shared-queue-test"
        var cancellations = 0
        try {
            assertTrue(SharedPressQueue.begin(device, "widget", SharedPressQueue.Source.WIDGET) {
                cancellations++; SharedPressQueue.finish(device, "widget")
            })
            assertFalse(SharedPressQueue.begin(device, "app", SharedPressQueue.Source.APP) {})
            SharedPressQueue.cancel(device, "old")
            assertEquals(0, cancellations)
            SharedPressQueue.cancel(device, "widget")
            assertEquals(1, cancellations)
            assertTrue(SharedPressQueue.begin(device, "new", SharedPressQueue.Source.APP) {})
            SharedPressQueue.finish(device, "widget")
            SharedPressQueue.cancel(device, "widget")
            assertEquals("new", SharedPressQueue[device]!!.id)
            assertTrue(SharedPressQueue.markDispatched(device, "new"))
            assertFalse(SharedPressQueue.markDispatched(device, "new"))
            SharedPressQueue.cancel(device, "new")
            assertNotNull(SharedPressQueue[device])
        } finally { SharedPressQueue.finish(device, "widget"); SharedPressQueue.finish(device, "new") }
    }
}
