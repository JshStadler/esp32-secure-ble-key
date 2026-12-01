package dev.logiclabs.remotekey

import org.junit.Assert.*
import org.junit.Test

class RadioPreparationSettingsTest {
    private val saved = mutableMapOf<String, String>()
    private fun settings() = RadioPreparationSettings(saved::get, { k, v -> saved[k] = v }, { saved.remove(it); Unit })
    private val config = RadioPreparationConfig(7, "AA:BB:CC:DD:EE:01", "Radio", "car", "AA:BB:CC:DD:EE:02")

    @Test fun configurationRoundTripsAndRejectsCorruptData() {
        settings().save(config)
        assertEquals(config, settings().config())
        assertNull(RadioPreparationConfig.decode("broken"))
        assertNull(RadioPreparationConfig.decode(config.copy(espAddress = "anything").encode()))
    }
    @Test fun onlySelectedConnectedRadioCanCreateOneDisconnectEventAcrossProcessInstances() {
        settings().save(config)
        assertNull(settings().disconnected(7, 10, true, 100))
        settings().connected(8, 10)
        assertNull(settings().disconnected(7, 10, true, 100))
        settings().connected(7, 10)
        assertNull(settings().disconnected(8, 10, true, 100))
        assertEquals(config, settings().disconnected(7, 10, true, 100))
        val token = settings().eventToken()!!
        assertNull(settings().disconnected(7, 10, true, 101))
        assertEquals(100L, settings().claimEvent(token, 10, 110))
        assertNull(settings().claimEvent(token, 10, 120))
        assertEquals(token, settings().eventToken()) // Claim preserves cancellation validation.
    }
    @Test fun bluetoothOffAndBootChangesConsumeTheEdgeWithoutStartingAnything() {
        settings().save(config)
        settings().connected(7, 10)
        assertNull(settings().disconnected(7, 10, false, 100))
        assertNull(settings().disconnected(7, 10, true, 101))
        settings().connected(7, 10)
        assertNull(settings().disconnected(7, 11, true, 100))
        settings().connected(7, -1)
        assertNull(settings().disconnected(7, -1, true, 100))
        assertNull(settings().eventToken())
    }
    @Test fun reconnectDisableAndRadioChangesInvalidateDeliveryAndRequireANewConnection() {
        settings().save(config)
        settings().connected(7, 10); settings().disconnected(7, 10, true, 100)
        val old = settings().eventToken()!!
        settings().connected(7, 10)
        assertNull(settings().claimEvent(old, 10, 101))
        settings().save(config.copy(radioAddress = "AA:BB:CC:DD:EE:03"))
        assertNull(settings().disconnected(7, 10, true, 102))
        settings().connected(7, 10); settings().disconnected(7, 10, true, 103)
        val changed = settings().eventToken()!!
        settings().clear()
        assertNull(settings().config())
        assertNull(settings().claimEvent(changed, 10, 104))
    }
    @Test fun reselectingAnAlreadyConnectedRadioPreservesItsObservedConnectionForTheNewTarget() {
        settings().save(config)
        settings().connected(7, 10)
        val changed = config.copy(profileId = "other", espAddress = "AA:BB:CC:DD:EE:03")
        settings().save(changed)
        assertEquals(changed, settings().disconnected(7, 10, true, 100))
        assertNull(settings().disconnected(7, 10, true, 101))
    }
    @Test fun eventCannotBeClaimedWithWrongTokenBootOrFutureTimestamp() {
        settings().save(config)
        settings().connected(7, 10); settings().disconnected(7, 10, true, 100)
        val token = settings().eventToken()!!
        assertNull(settings().claimEvent("other", 10, 110))
        assertNull(settings().claimEvent(token, 11, 110))
        assertNull(settings().claimEvent(token, 10, 99))
        assertEquals(100L, settings().claimEvent(token, 10, 110))
    }
    @Test fun fixedWindowIncludesConnectionTimeAndNeverRenews() {
        val window = RadioPreparationWindow(config, 1_000, 75_000)
        assertEquals(70_000L, window.remaining(6_000))
        assertTrue(window.valid(75_999, config))
        assertFalse(window.valid(76_000, config))
        assertFalse(window.valid(2_000, config.copy(profileId = "other")))
        assertFalse(RadioPreparationWindow(config, 0, 0).valid(0, config))
    }
}
