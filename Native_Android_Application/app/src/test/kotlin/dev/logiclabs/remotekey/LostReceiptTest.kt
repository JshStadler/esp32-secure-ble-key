package dev.logiclabs.remotekey

import android.Manifest
import android.bluetooth.*
import android.content.pm.PackageManager
import android.os.Looper
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadows.ShadowBluetoothGatt
import java.time.Duration

/** Exercise the real ATT queue, link generations, retries and status handling. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], shadows = [LostReceiptTest.Gatt::class])
@Suppress("DEPRECATION")
class LostReceiptTest {
    @Implements(BluetoothGatt::class)
    class Gatt : ShadowBluetoothGatt() {
        var mtuLimit = 517
        var dropChallenge = false
        @Implementation
        override fun requestMtu(mtu: Int) = super.requestMtu(minOf(mtu, mtuLimit))

        @Implementation
        fun readCharacteristic(c: BluetoothGattCharacteristic): Boolean {
            if (dropChallenge && c.uuid == BleDeviceProfiles.GATE.challengeUuid) return true
            if (c.uuid == BleDeviceProfiles.GATE.statusUuid || c.uuid.toString().endsWith("789d")) {
                android.os.Handler(Looper.getMainLooper()).postDelayed({ readIncomingCharacteristic(c) }, 30)
                return true
            }
            return readIncomingCharacteristic(c)
        }
    }

    private val profile = BleDeviceProfiles.GATE
    private val address = "00:11:22:33:44:55"
    private var key = "synthetic-review-key"
    private val writes = mutableListOf<ByteArray>()
    private val wire = mutableListOf<ByteArray>()
    private val results = mutableListOf<String>()
    private var checking = 0
    private var ready = false

    private val listener = object : BleCarKeyClient.Listener {
        override fun onDeviceAddress(address: String) {}
        override fun onDeviceState(state: String) {}
        override fun onReadyChanged(ready: Boolean) { this@LostReceiptTest.ready = ready }
        override fun onCheckingReceipt() { checking++ }
        override fun onCommandResult(success: Boolean, message: String) { results += message }
        override fun onDiagnostic(message: String) {}
        override fun onState(state: BleCarKeyClient.State, message: String) {}
        override fun onPskUpdateResult(success: Boolean, message: String) {}
        override fun onOtaProgress(sent: Int, total: Int) {}
        override fun onOtaResult(success: Boolean, message: String) {}
    }

    private fun advance(ms: Long) = shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(ms))

    private inner class Gate(val link: BluetoothGatt, seed: Int, mtu: Int = 517) {
        val service = BluetoothGattService(profile.serviceUuid, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        fun characteristic(uuid: java.util.UUID) = BluetoothGattCharacteristic(uuid, 10, 17).also { service.addCharacteristic(it) }
        val nonce = characteristic(profile.challengeUuid)
        val status = characteristic(profile.statusUuid)
        val access = characteristic(java.util.UUID.fromString(profile.commandUuid.toString().dropLast(2) + "9d"))
        init {
            characteristic(profile.identityUuid).value = ByteArray(16) { (seed + it).toByte() } +
                "blekey|3|gate-main|gate|press,key3,access1".toByteArray()
            characteristic(profile.commandUuid)
            nonce.value = ByteArray(16) { (seed + it).toByte() }
            (shadowOf(link) as Gatt).mtuLimit = mtu
            shadowOf(link).addDiscoverableService(service)
            shadowOf(link).notifyConnection(address)
            advance(5)
        }
        fun capture(result: Int) {
            val frame = requireNotNull(shadowOf(link).latestWrittenBytes)
            wire += frame
            val slot = AccessProtocol.slot(key)
            val op = frame[0].toInt() and 255
            val request = when {
                frame.size == 33 -> frame.copyOf(17)
                op == 0x34 -> byteArrayOf(0x32, frame[1]) + nonce.value.copyOfRange(1,16)
                op == 0xc0 || op in 0xa0..0xaf -> {
                    assertEquals(if (slot == 0) 0xc0 else 0x9f + slot, op)
                    byteArrayOf(0x35, slot.toByte()) + frame.copyOfRange(1,8) + ByteArray(8)
                }
                else -> {
                    assertEquals(if (slot == 0) 0xd0 else 0xaf + slot, op)
                    val oldId = writes.last().copyOfRange(1,17)
                    val start = 1 + (nonce.value[0].toInt() and 255) % 13
                    assertArrayEquals(oldId.copyOfRange(start, start+3), frame.copyOfRange(1,4))
                    byteArrayOf(0x33) + oldId
                }
            }
            writes += request
            val binding = if (frame.size != 33 && slot == 0) "gate-main-press" else "gate-main"
            val body = "\u0000$binding\u0000".toByteArray() + request + nonce.value
            val size = if (request[0].toInt() == 0x35) 12 else 16
            assertArrayEquals(CarKeyProtocol.hmac("BLEKEY-V3".toByteArray() + body, key).copyOf(size),
                frame.copyOfRange(frame.size - size, frame.size))
            val tag = CarKeyProtocol.hmac("BLEKEY-V3-ACK".toByteArray() + body + result.toByte(), key)
            status.value = byteArrayOf(0xd3.toByte(), request[0], result.toByte()) + tag.copyOf(16)
            nonce.value = tag.copyOfRange(16, 32)
        }
    }

    @Test fun lostResultReconnectsWithQueryOnlyAndIgnoresLateOldLink() = runLoss(2, "Pressed")
    @Test fun restartedEspLeavesOutcomeUncertainWithoutReplaying() = runLoss(0, "Unable to confirm — check the device")

    private fun client(): BleCarKeyClient {
        val app = RuntimeEnvironment.getApplication()
        shadowOf(app.packageManager).setSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE, true)
        shadowOf(app).grantPermissions(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        val manager = app.getSystemService(BluetoothManager::class.java)
        shadowOf(manager.adapter).setEnabled(true)
        return BleCarKeyClient(app, manager, profile, listener)
    }
    private fun BleCarKeyClient.link() = BleCarKeyClient::class.java.getDeclaredField("gatt")
        .apply { isAccessible = true }.get(this) as BluetoothGatt

    @Test fun approvedWatchSurvivesLostNextChallengeWithoutReplayingGrant() {
        val client = client()
        try {
            client.start(key, address, true)
            val gate = Gate(client.link(), 10)
            gate.capture(6)
            advance(40)
            val transport = shadowOf(gate.link) as Gatt
            transport.dropChallenge = true
            val change = AccessProtocol.Change(AccessProtocol.GRANT, 1, 16, "Joshua-Watch",
                AccessProtocol.credential(1, "a".repeat(32)))
            val confirmations = mutableListOf<String?>()
            client.manage(change) { list, _ -> confirmations.add(list?.entries?.single()?.name) }
            advance(5)
            val packet = requireNotNull(transport.latestWrittenBytes)
            val derived = CarKeyProtocol.hmac("RK-ACCESS-1-REPLY\u0000gate-main\u0000".toByteArray() +
                gate.nonce.value + packet.copyOf(12), key)
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            val iv = ByteArray(12) { it.toByte() }
            cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(derived, "AES"),
                javax.crypto.spec.GCMParameterSpec(128, iv))
            cipher.updateAAD(packet)
            gate.access.value = iv + cipher.doFinal(ByteArray(405).apply {
                this[1] = 17
                this[5] = 1
                change.name.toByteArray().copyInto(this, 6)
            })
            advance(40)
            assertEquals(listOf("Joshua-Watch"), confirmations)
            assertFalse(client.readyForRequest)
            advance(6100)
            assertEquals(listOf("Joshua-Watch"), confirmations)
            assertFalse(client.readyForRequest)
        } finally { client.stop() }
    }

    @Test fun onlyOwnerCanReadDirectoryAndChallengeIsRefreshedAfterManagement() {
        val client = client()
        try {
            client.start(key, address, true)
            val gate = Gate(client.link(), 10)
            gate.capture(6)
            advance(40)
            var received: AccessProtocol.Directory? = null
            client.manage(AccessProtocol.Change()) { list, error ->
                assertNull(error)
                received = list
            }
            advance(5)
            val packet = requireNotNull(shadowOf(gate.link).latestWrittenBytes)
            assertEquals(86, packet.size)
            val derived = CarKeyProtocol.hmac("RK-ACCESS-1-REPLY\u0000gate-main\u0000".toByteArray() +
                gate.nonce.value + packet.copyOf(12), key)
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            val iv = ByteArray(12) { it.toByte() }
            cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(derived, "AES"),
                javax.crypto.spec.GCMParameterSpec(128, iv))
            cipher.updateAAD(packet)
            gate.access.value = iv + cipher.doFinal(ByteArray(405).apply { this[1] = 17 })
            gate.nonce.value = gate.nonce.value.reversedArray()
            advance(40)
            assertEquals(17, received?.revision)
            assertTrue(ready)
            client.press()
            advance(5)
            gate.capture(2)
            advance(40)
            assertEquals(listOf("Pressed"), results)
            client.stop()

            key = AccessProtocol.credential(12, "0123456789abcdef0123456789abcdef")
            client.start(key, address, true)
            val guest = Gate(client.link(), 21)
            guest.capture(6)
            advance(40)
            val proof = shadowOf(guest.link).latestWrittenBytes
            assertEquals(12, proof!![1].toInt())
            var denied = false
            client.manage(AccessProtocol.Change()) { list, error -> denied = list == null && error != null }
            assertTrue(denied)
            assertArrayEquals(proof, shadowOf(guest.link).latestWrittenBytes)
        } finally { client.stop() }
    }

    @Test fun compactOwnerCanPressButCannotManageAndRecoversOnFullLink() {
        runLoss(2, "Pressed", 23, 36)
    }

    @Test fun compactGuestRecoversOnCompactLink() {
        key = AccessProtocol.credential(16, "0123456789abcdef0123456789abcdef")
        runLoss(2, "Pressed", 35, 23)
    }

    @Test fun fullPressRecoversOnCompactOwnerLink() {
        runLoss(2, "Pressed", 36, 23)
    }

    private fun runLoss(result: Int, expected: String, mtu: Int = 517, reconnectMtu: Int = 517) {
        val client = client()
        try {
            client.start(key, address, true)
            val first = Gate(client.link(), 1, mtu)
            first.capture(6)
            advance(110)
            assertTrue(ready)
            if (mtu < 36) {
                var denied = false
                client.manage(AccessProtocol.Change()) { list, error -> denied = list == null && error != null }
                assertTrue(denied)
                assertArrayEquals(wire[0], shadowOf(first.link).latestWrittenBytes)
            }
            client.press()
            advance(5)
            first.capture(2)
            shadowOf(first.link).notifyDisconnection(address)
            advance(410)
            assertEquals(1, checking)
            assertTrue(results.isEmpty())
            val second = Gate(client.link(), 222, reconnectMtu)
            assertNotSame(first.link, second.link)
            second.capture(result)
            shadowOf(first.link).gattCallback.onCharacteristicRead(first.link, first.status, first.status.value, 0)
            advance(110)
            assertEquals(listOf(if (mtu < 36) 20 else 33, if (mtu < 36) 18 else 33,
                if (reconnectMtu < 36) 20 else 33), wire.map { it.size })
            assertEquals(listOf(if (mtu < 36) 0x35 else 0x31, 0x32, 0x33), writes.map { it[0].toInt() })
            assertArrayEquals(writes[1].copyOfRange(1, 17), writes[2].copyOfRange(1, 17))
            assertEquals(listOf(expected), results)
            assertTrue(ready)
        } finally { client.stop() }
    }
}
