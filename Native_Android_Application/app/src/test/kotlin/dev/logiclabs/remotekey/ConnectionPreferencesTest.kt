package dev.logiclabs.remotekey

import org.junit.Assert.*
import org.junit.Test

class ConnectionPreferencesTest {
    @Test fun customDurationsRoundTripAndRejectOverflowOrInvalidInput() {
        val duration = BackgroundConnectionDuration.custom(75)
        assertEquals(75_000, duration.milliseconds)
        assertEquals(duration, BackgroundConnectionDuration.fromSaved(duration.name))
        assertEquals("75 seconds", duration.label)
        assertEquals("3 minutes", BackgroundConnectionDuration.custom(180).label)
        assertEquals(90L, DurationInput.seconds(" 90 ", false))
        assertEquals(180L, DurationInput.seconds("3", true))
        listOf("0", "-1", "1.5", "", "9223372036854775807").forEach { assertNull(DurationInput.seconds(it, true)) }
        assertNull(DurationInput.seconds("86401", false))
        assertEquals(86_400L, DurationInput.seconds("1440", true))
        assertEquals(BackgroundConnectionDuration.TWO_MINUTES, BackgroundConnectionDuration.fromSaved("SECONDS:999999999999999999999"))
        assertEquals(10_000, PressConnectionTimeout.milliseconds(null))
        assertEquals(90_000, PressConnectionTimeout.milliseconds("90"))
        assertEquals(10_000, PressConnectionTimeout.milliseconds("0"))
    }
    @Test fun oldAndInvalidPreferencesRetainExistingTwoMinuteBehavior() {
        listOf(null, "", "bad", "-1", "99999999").forEach {
            assertEquals(BackgroundConnectionDuration.TWO_MINUTES, BackgroundConnectionDuration.fromSaved(it))
        }
        BackgroundConnectionDuration.entries.forEach {
            assertEquals(it, BackgroundConnectionDuration.fromSaved(it.name))
        }
    }

    @Test fun existingDevicesAutoConnectUntilExplicitlyDisabled() {
        assertTrue(ConnectionPreferences.shouldAutoConnect(null, true))
        assertTrue(ConnectionPreferences.shouldAutoConnect("true", true))
        assertFalse(ConnectionPreferences.shouldAutoConnect("false", true))
        assertFalse(ConnectionPreferences.shouldAutoConnect(null, false))
    }

    @Test fun reconnectCannotInterruptAnyMutatingOperationOrFirmwarePicker() {
        assertTrue(ConnectionPreferences.canRestart(false, false, false, false, false))
        for (busyIndex in 0..4) {
            val busy = List(5) { it == busyIndex }
            assertFalse(ConnectionPreferences.canRestart(busy[0], busy[1], busy[2], busy[3], busy[4]))
        }
    }
}
