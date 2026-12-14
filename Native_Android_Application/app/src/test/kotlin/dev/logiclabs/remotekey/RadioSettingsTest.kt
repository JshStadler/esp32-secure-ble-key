package dev.logiclabs.remotekey

import org.junit.Assert.*
import org.junit.Test

class RadioSettingsTest {
    private val timingOnly = RadioSettings(80, 160, 320, 640, 60)

    @Test fun defaultsKeepFullPowerAfterInactivity() {
        val defaults = RadioSettings.DEFAULT
        assertEquals(timingOnly.copy(txPowerDbm = 9, idleTxPowerDbm = 9), defaults)
        assertTrue(RadioSettings.DEFAULT_POWER_DBM in RadioSettings.TX_POWER_LEVELS)
        assertArrayEquals(timingOnly.encode() + byteArrayOf(9, 9), defaults.encode())
    }

    @Test fun preservesExistingDefaultsAndExactBleUnits() {
        assertEquals(timingOnly, RadioSettings.fromInput("50-100", "200-400", "60"))
        assertEquals("50-100", timingOnly.recentText())
        assertEquals("200-400", timingOnly.inactiveText())
        assertArrayEquals(byteArrayOf(80, 0, -96, 0, 64, 1, -128, 2, 60, 0), timingOnly.encode())
        assertEquals(33, RadioSettings.fromInput("20.625", "2000", "5").fastMin)
    }
    @Test fun supportsFixedIntervalsAndLimits() {
        val config = RadioSettings.fromInput("20", "2000", "3600")
        assertTrue(config.valid())
        assertEquals("20", config.recentText())
        assertEquals("2000", config.inactiveText())
    }
    @Test fun rejectsUnsafeInvertedOrUnrepresentableValues() {
        listOf(Triple("19", "400", "60"), Triple("2001", "2001", "60"),
            Triple("50-20", "400", "60"), Triple("100", "50", "60"),
            Triple("100", "200-100", "60"), Triple("100", "400", "0"),
            Triple("100", "400", "3601"), Triple("100", "400", "abc"),
            Triple("100", "400", "60.5"), Triple("21", "400", "60"),
            Triple("50-100-200", "400", "60"), Triple("", "400", "60")
        ).forEach { (a, b, c) -> assertTrue(runCatching { RadioSettings.fromInput(a, b, c) }.isFailure) }
    }
    @Test fun authenticatesExactSettingsAndFreshNonce() {
        val nonce = ByteArray(16) { it.toByte() }
        val packet = timingOnly.packet(nonce, "test-key")
        assertEquals(43, packet.size)
        assertEquals(4.toByte(), packet[0])
        assertArrayEquals(timingOnly.encode(), packet.copyOfRange(1, 11))
        assertFalse(packet.contentEquals(timingOnly.copy(idleSeconds = 120).packet(nonce, "test-key")))
        assertFalse(packet.contentEquals(timingOnly.packet(ByteArray(16), "test-key")))
        assertFalse(packet.contentEquals(timingOnly.packet(nonce, "other-key")))
        val transcript = "BLEKEY-RADIO1\u0000car-main\u0000".toByteArray() + nonce + packet.copyOfRange(1, 11)
        assertEquals(49, transcript.size)
        assertArrayEquals(CarKeyProtocol.hmac(transcript, "test-key"), packet.copyOfRange(11, 43))
        // Independently calculated with Python's hmac/struct implementations.
        assertEquals("864d65c712232ba2baf4ac0b64dd7924c1321b428ceeaf471118fef5aec2016e",
            packet.copyOfRange(11, 43).joinToString("") { "%02x".format(it) })
        assertTrue(runCatching { timingOnly.packet(ByteArray(15), "test-key") }.isFailure)
    }
    @Test fun powerUsesVersionedFullMacAndSignedByteWithoutChangingLegacyPackets() {
        val nonce = ByteArray(16) { it.toByte() }
        val settings = timingOnly.copy(txPowerDbm = -12)
        val packet = settings.packet(nonce, "test-key")
        assertEquals(44, packet.size)
        assertEquals(5.toByte(), packet[0])
        assertEquals((-12).toByte(), packet[11])
        assertEquals("8773aca385f2cf69f73cc55b896addffa6ce85e25154ed9f56c9d132c8e3e00c", packet.copyOfRange(12, 44).joinToString("") { "%02x".format(it) })
        assertFalse(packet.contentEquals(settings.copy(txPowerDbm = 9).packet(nonce, "test-key")))
        assertFalse(packet.contentEquals(settings.packet(ByteArray(16), "test-key")))
        RadioSettings.TX_POWER_LEVELS.forEach { assertTrue(settings.copy(txPowerDbm = it).valid()) }
        listOf(-15, -11, 1, 10, 12, 127).forEach { power ->
            assertFalse(settings.copy(txPowerDbm = power).valid())
            assertTrue(runCatching { settings.copy(txPowerDbm = power).packet(nonce, "test-key") }.isFailure)
        }
        assertEquals(43, settings.copy(txPowerDbm = null).packet(nonce, "test-key").size)
    }

    @Test fun dualPowerAuthenticatesBothTargetsAndRetainsOlderWireVersions() {
        val settings = timingOnly.copy(txPowerDbm = 9, idleTxPowerDbm = -3)
        val nonce = ByteArray(16) { it.toByte() }
        val packet = settings.packet(nonce, "test-key")
        assertTrue(settings.valid())
        assertEquals(3, settings.wireVersion)
        assertEquals(48, settings.minimumMtu)
        assertEquals(45, packet.size)
        assertEquals(6.toByte(), packet[0])
        assertEquals(9.toByte(), packet[11])
        assertEquals((-3).toByte(), packet[12])
        assertEquals("593a0fc317602662aeb9877d5f8e95ff3ec3e0f01fdaada82035e2ed0b64e280", packet.copyOfRange(13, 45).joinToString("") { "%02x".format(it) })
        assertFalse(packet.contentEquals(settings.copy(idleTxPowerDbm = 0).packet(nonce, "test-key")))
        assertFalse(packet.contentEquals(settings.copy(txPowerDbm = 6).packet(nonce, "test-key")))
        assertFalse(packet.contentEquals(settings.packet(ByteArray(16), "test-key")))
        assertEquals(2, settings.copy(idleTxPowerDbm = null).wireVersion)
        assertEquals(47, settings.copy(idleTxPowerDbm = null).minimumMtu)
        assertEquals(1, timingOnly.wireVersion)
        assertEquals(46, timingOnly.minimumMtu)
    }
    @Test fun inactivePowerCannotExceedRecentPowerAndEqualPowerStaysValid() {
        RadioSettings.TX_POWER_LEVELS.forEach { recent ->
            RadioSettings.TX_POWER_LEVELS.forEach { idle ->
                assertEquals(idle <= recent, timingOnly.copy(txPowerDbm = recent, idleTxPowerDbm = idle).valid())
            }
        }
        assertFalse(timingOnly.copy(idleTxPowerDbm = 3).valid())
        assertFalse(timingOnly.copy(txPowerDbm = 9, idleTxPowerDbm = 1).valid())
        assertTrue(runCatching { timingOnly.copy(txPowerDbm = 3, idleTxPowerDbm = 9).encode() }.isFailure)
    }

}
