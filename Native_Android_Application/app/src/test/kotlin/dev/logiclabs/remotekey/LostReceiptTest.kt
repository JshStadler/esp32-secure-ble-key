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
        @Implementation
        fun readCharacteristic(c: BluetoothGattCharacteristic): Boolean {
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

    private inner class Gate(val link: BluetoothGatt, seed: Int) {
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
            shadowOf(link).addDiscoverableService(service)
            shadowOf(link).notifyConnection(address)
            advance(5)
        }
        fun capture(result: Int) {
            val request = requireNotNull(shadowOf(link).latestWrittenBytes)
            writes += request
            val body = "\u0000gate-main\u0000".toByteArray() + request.copyOf(17) + nonce.value
            assertArrayEquals(CarKeyProtocol.hmac("BLEKEY-V3".toByteArray() + body, key).copyOf(16),
                request.copyOfRange(17, 33))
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

    private fun runLoss(result: Int, expected: String) {
        val client = client()
        try {
            client.start(key, address, true)
            val first = Gate(client.link(), 1)
            first.capture(6)
            advance(110)
            assertTrue(ready)
            client.press()
            advance(5)
            first.capture(2)
            shadowOf(first.link).notifyDisconnection(address)
            advance(410)
            assertEquals(1, checking)
            assertTrue(results.isEmpty())
            val second = Gate(client.link(), 42)
            assertNotSame(first.link, second.link)
            second.capture(result)
            shadowOf(first.link).gattCallback.onCharacteristicRead(first.link, first.status, first.status.value, 0)
            advance(110)
            assertEquals(listOf(0x31, 0x32, 0x33), writes.map { it[0].toInt() })
            assertArrayEquals(writes[1].copyOfRange(1, 17), writes[2].copyOfRange(1, 17))
            assertEquals(listOf(expected), results)
            assertTrue(ready)
        } finally { client.stop() }
    }
}
