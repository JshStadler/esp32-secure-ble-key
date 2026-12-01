package dev.logiclabs.remotekey

import android.bluetooth.BluetoothManager
import android.companion.AssociationInfo
import android.companion.CompanionDeviceService
import android.companion.DevicePresenceEvent
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat

/** Bound by Android for the user-approved radio association; never requests a press. */
@RequiresApi(33)
class RadioCompanionService : CompanionDeviceService() {
    internal var settingsFactory: () -> RadioPreparationSettings = { RadioPreparationSettings(SecureStore(this)) }
    private val preferences get() = settingsFactory()
    private fun connected(id: Int) {
        runCatching {
            preferences.connected(id, Settings.Global.getInt(contentResolver, Settings.Global.BOOT_COUNT, -1))
            WidgetPressService.cancelRadioPreparation(id)
        }.onFailure { log("Could not record radio connection") }
    }
    private fun disconnected(id: Int) {
        runCatching {
            val available = BluetoothAvailability.read(this, getSystemService(BluetoothManager::class.java)) == BluetoothAvailability.AVAILABLE
            val config = preferences.disconnected(id,
                Settings.Global.getInt(contentResolver, Settings.Global.BOOT_COUNT, -1), available, SystemClock.elapsedRealtime()) ?: return
            log("Selected car radio disconnected; preparing ESP connection only")
            ContextCompat.startForegroundService(this, Intent(this, WidgetPressService::class.java)
                .setAction(WidgetPressService.PREPARE_RADIO).putExtra("radio_config", config.encode())
                .putExtra("radio_event", preferences.eventToken()))
        }.onFailure { log("Automatic connection could not start. Open Remote Key and check radio automation settings.") }
    }
    @Deprecated("Compatibility for Android 13–15")
    override fun onDeviceAppeared(associationInfo: AssociationInfo) {
        if (Build.VERSION.SDK_INT < 36) connected(associationInfo.id)
    }
    @Deprecated("Compatibility for Android 13–15")
    override fun onDeviceDisappeared(associationInfo: AssociationInfo) {
        if (Build.VERSION.SDK_INT < 36) disconnected(associationInfo.id)
    }
    @RequiresApi(36)
    override fun onDevicePresenceEvent(event: DevicePresenceEvent) {
        when (event.event) {
            DevicePresenceEvent.EVENT_BT_CONNECTED -> connected(event.associationId)
            DevicePresenceEvent.EVENT_BT_DISCONNECTED -> disconnected(event.associationId)
        }
    }
    private fun log(message: String) = EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "Radio automation: $message")
}
