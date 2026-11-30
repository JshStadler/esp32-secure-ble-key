package dev.logiclabs.remotekey

import org.junit.Assert.*
import org.junit.Test

class SharedPressQueueTest {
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
