package dev.logiclabs.remotekey

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.companion.DevicePresenceEvent
import android.provider.Settings
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class RadioCompanionServiceTest {
    @Test @Config(sdk = [35]) @Suppress("DEPRECATION") fun android15ReceivesLegacyAssociationCallbacks() {
        val app = RuntimeEnvironment.getApplication()
        shadowOf(app.packageManager).setSystemFeature(android.content.pm.PackageManager.FEATURE_BLUETOOTH_LE, true)
        shadowOf(app).grantPermissions(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        shadowOf(BluetoothAdapter.getDefaultAdapter()).setEnabled(true)
        Settings.Global.putInt(app.contentResolver, Settings.Global.BOOT_COUNT, 10)
        val data = mutableMapOf<String, String>()
        val settings = RadioPreparationSettings(data::get, { k, v -> data[k] = v }, { data.remove(it); Unit })
        val config = RadioPreparationConfig(7, "AA:BB:CC:DD:EE:01", "Radio", "car", "AA:BB:CC:DD:EE:02")
        settings.save(config)
        val association = org.robolectric.shadows.AssociationInfoBuilder.newBuilder().setId(7).setUserId(0)
            .setPackageName(app.packageName).setDeviceMacAddress(config.radioAddress).build()
        val controller = Robolectric.buildService(RadioCompanionService::class.java).create()
        val service = controller.get()
        service.settingsFactory = { settings }
        try {
            service.onDeviceAppeared(association)
            service.onDeviceDisappeared(association)
            assertEquals(WidgetPressService.PREPARE_RADIO, shadowOf(app).nextStartedService?.action)
        } finally { controller.destroy() }
    }
    @Test fun android16OnlySelectedClassicRadioDisconnectStartsConnectionService() {
        val app = RuntimeEnvironment.getApplication()
        shadowOf(app.packageManager).setSystemFeature(android.content.pm.PackageManager.FEATURE_BLUETOOTH_LE, true)
        shadowOf(app).grantPermissions(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        shadowOf(BluetoothAdapter.getDefaultAdapter()).setEnabled(true)
        Settings.Global.putInt(app.contentResolver, Settings.Global.BOOT_COUNT, 10)
        val data = mutableMapOf<String, String>()
        val settings = RadioPreparationSettings(data::get, { k, v -> data[k] = v }, { data.remove(it); Unit })
        val config = RadioPreparationConfig(7, "AA:BB:CC:DD:EE:01", "Radio", "car", "AA:BB:CC:DD:EE:02")
        settings.save(config)
        val controller = Robolectric.buildService(RadioCompanionService::class.java).create()
        val service = controller.get()
        service.settingsFactory = { settings }
        fun event(id: Int, type: Int) = service.onDevicePresenceEvent(DevicePresenceEvent(id, type, null))
        try {
            event(7, DevicePresenceEvent.EVENT_BT_DISCONNECTED)
            event(8, DevicePresenceEvent.EVENT_BT_CONNECTED)
            event(8, DevicePresenceEvent.EVENT_BT_DISCONNECTED)
            event(7, DevicePresenceEvent.EVENT_BLE_APPEARED)
            event(7, DevicePresenceEvent.EVENT_BLE_DISAPPEARED)
            assertNull(shadowOf(app).nextStartedService)
            event(7, DevicePresenceEvent.EVENT_BT_CONNECTED)
            event(7, DevicePresenceEvent.EVENT_BT_DISCONNECTED)
            val start = shadowOf(app).nextStartedService!!
            assertEquals(WidgetPressService::class.java.name, start.component?.className)
            assertEquals(WidgetPressService.PREPARE_RADIO, start.action)
            assertEquals(config, RadioPreparationConfig.decode(start.getStringExtra("radio_config")))
            assertEquals(settings.eventToken(), start.getStringExtra("radio_event"))
            assertFalse(start.hasExtra("request_id"))
            assertFalse(start.hasExtra("authenticated"))
            assertNull(SharedPressQueue["car"])
            event(7, DevicePresenceEvent.EVENT_BT_DISCONNECTED)
            assertNull(shadowOf(app).nextStartedService)
            event(7, DevicePresenceEvent.EVENT_BT_CONNECTED)
            assertNull(settings.eventToken())
            shadowOf(BluetoothAdapter.getDefaultAdapter()).setEnabled(false)
            event(7, DevicePresenceEvent.EVENT_BT_DISCONNECTED)
            assertNull(shadowOf(app).nextStartedService)
        } finally { controller.destroy() }
    }
}
