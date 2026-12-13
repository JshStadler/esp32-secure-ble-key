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
        fun readCharacteristic(c: BluetoothGattCharacteristic) = readIncomingCharacteristic(c)
    }

    private val profile = BleDeviceProfiles.GATE
    private val address = "00:11:22:33:44:55"
    private val key = "synthetic-review-key"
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
        init {
            characteristic(profile.identityUuid).value = "blekey|3|gate-main|gate|press,key3".toByteArray()
            characteristic(profile.commandUuid)
            nonce.value = ByteArray(16) { (seed + it).toByte() }
            shadowOf(link).addDiscoverableService(service)
            shadowOf(link).notifyConnection(address)
            advance(310)
        }
        fun capture(result: Int) {
            val request = requireNotNull(shadowOf(link).latestWrittenBytes)
            writes += request
            val body = "\u0000gate-main\u0000".toByteArray() + request.copyOf(17) + nonce.value
            assertArrayEquals(CarKeyProtocol.hmac("BLEKEY-V3".toByteArray() + body, key).copyOf(16),
                request.copyOfRange(17, 33))
            val tag = CarKeyProtocol.hmac("BLEKEY-V3-ACK".toByteArray() + body + result.toByte(), key)
            status.value = byteArrayOf(0xd3.toByte(), request[0], result.toByte()) + tag.copyOf(16)
            nonce.value = nonce.value.reversedArray()
        }
    }

    @Test fun lostResultReconnectsWithQueryOnlyAndIgnoresLateOldLink() = runLoss(2, "Pressed")
    @Test fun restartedEspLeavesOutcomeUncertainWithoutReplaying() = runLoss(0, "Unable to confirm — check the device")

    private fun runLoss(result: Int, expected: String) {
        val app = RuntimeEnvironment.getApplication()
        shadowOf(app.packageManager).setSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE, true)
        shadowOf(app).grantPermissions(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        val manager = app.getSystemService(BluetoothManager::class.java)
        shadowOf(manager.adapter).setEnabled(true)
        val client = BleCarKeyClient(app, manager, profile, listener)
        fun latest() = BleCarKeyClient::class.java.getDeclaredField("gatt").apply { isAccessible = true }.get(client) as BluetoothGatt
        try {
            client.start(key, address, true)
            val first = Gate(latest(), 1)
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
            val second = Gate(latest(), 42)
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
