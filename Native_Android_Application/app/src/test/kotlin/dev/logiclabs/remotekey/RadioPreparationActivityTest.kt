package dev.logiclabs.remotekey

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.companion.CompanionDeviceManager
import android.content.pm.PackageManager
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import android.widget.Button
import android.widget.Spinner
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.AssociationInfoBuilder

@RunWith(RobolectricTestRunner::class)
class RadioPreparationActivityTest {
    private fun texts(view: View): List<String> = if (view is ViewGroup)
        (0 until view.childCount).flatMap { texts(view.getChildAt(it)) }
        else if (view is TextView) listOf(view.text.toString()) else emptyList()
    @Test @Config(sdk = [24]) fun unsupportedPhoneShowsExplanationWithoutLoadingCompanionApis() {
        val controller = Robolectric.buildActivity(RadioPreparationActivity::class.java).setup()
        try {
            assertTrue(texts(controller.get().findViewById(android.R.id.content)).any { it.contains("requires Android 13") })
            assertFalse(controller.get().resources.getBoolean(R.bool.radio_preparation_supported))
        } finally { controller.pause().stop().destroy() }
    }
    @Test @Config(sdk = [36]) fun nearbyDevicePermissionAndCompanionFeatureGateSetup() {
        val app = RuntimeEnvironment.getApplication()
        shadowOf(app.packageManager).setSystemFeature(PackageManager.FEATURE_COMPANION_DEVICE_SETUP, true)
        shadowOf(app).denyPermissions(Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_SCAN)
        val controller = Robolectric.buildActivity(RadioPreparationActivity::class.java).setup()
        try {
            val content = texts(controller.get().findViewById(android.R.id.content))
            assertTrue(content.contains("Allow Nearby devices"))
            assertTrue(controller.get().resources.getBoolean(R.bool.radio_preparation_supported))
        } finally { controller.pause().stop().destroy() }
    }
    @Test @Config(sdk = [35]) fun selectionUsesPairedClassicRadiosAndStandaloneEspsAndCanBeDisabled() {
        val app = RuntimeEnvironment.getApplication()
        shadowOf(app.packageManager).setSystemFeature(PackageManager.FEATURE_COMPANION_DEVICE_SETUP, true)
        shadowOf(app).grantPermissions(Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_SCAN)
        val adapter = BluetoothAdapter.getDefaultAdapter()
        shadowOf(adapter).setEnabled(true)
        val radio = adapter.getRemoteDevice("AA:BB:CC:DD:EE:01")
        shadowOf(radio).setName("Car radio"); shadowOf(radio).setType(BluetoothDevice.DEVICE_TYPE_CLASSIC)
        val ble = adapter.getRemoteDevice("AA:BB:CC:DD:EE:03")
        shadowOf(ble).setName("BLE accessory"); shadowOf(ble).setType(BluetoothDevice.DEVICE_TYPE_LE)
        shadowOf(adapter).setBondedDevices(setOf(radio, ble))
        val manager = app.getSystemService(CompanionDeviceManager::class.java)
        shadowOf(manager).addAssociation(AssociationInfoBuilder.newBuilder().setId(7).setUserId(0)
            .setPackageName(app.packageName).setDeviceMacAddress(radio.address).build())
        val data = mutableMapOf<String, String>()
        val settings = RadioPreparationSettings(data::get, { k, v -> data[k] = v }, { data.remove(it); Unit })
        val car = BleDeviceProfiles.CAR
        val controller = Robolectric.buildActivity(RadioPreparationActivity::class.java)
        val activity = controller.get()
        activity.settingsFactory = { settings }
        activity.loadProfiles = { listOf(BleDeviceProfiles.GATE, car) }
        val values = mutableMapOf(car.pskStoreKey to "key", car.addressStoreKey to "AA:BB:CC:DD:EE:02",
            BackgroundConnectionDuration.STORE_KEY to BackgroundConnectionDuration.custom(75).name)
        activity.readSetting = values::get
        controller.setup()
        fun children(view: View): List<View> = listOf(view) + if (view is ViewGroup)
            (0 until view.childCount).flatMap { children(view.getChildAt(it)) } else emptyList()
        fun views() = children(activity.findViewById(android.R.id.content))
        fun button(label: String) = views().filterIsInstance<Button>().single { it.text == label }
        try {
            val radios = views().filterIsInstance<Spinner>().single { it.contentDescription == "Car radio" }
            val esps = views().filterIsInstance<Spinner>().single { it.contentDescription == "Standalone ESP" }
            assertEquals(1, radios.count)
            assertTrue(radios.selectedItem.toString().contains("Car radio"))
            assertEquals(1, esps.count)
            assertEquals(car.displayName, esps.selectedItem)
            assertTrue(texts(activity.findViewById(android.R.id.content)).any { it.contains("75 seconds") })
            values.remove(car.pskStoreKey)
            button("Select radio and enable").performClick()
            assertNull(settings.config())
            values[car.pskStoreKey] = "key"
            button("Select radio and enable").performClick()
            assertEquals(RadioPreparationConfig(7, radio.address, "Car radio", car.id, "AA:BB:CC:DD:EE:02"), settings.config())
            assertEquals(radio.address, shadowOf(manager).lastObservingDevicePresenceDeviceAddress)
            assertNull(SharedPressQueue[car.id])
            button("Disable radio automation").performClick()
            assertNull(settings.config())
            assertTrue(manager.myAssociations.isEmpty())
            assertEquals(setOf(radio, ble), adapter.bondedDevices)
        } finally { controller.pause().stop().destroy() }
    }
}
