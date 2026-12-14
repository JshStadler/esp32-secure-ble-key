package dev.logiclabs.remotekey

import android.Manifest
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.companion.AssociationInfo
import android.companion.AssociationRequest
import android.companion.BluetoothDeviceFilter
import android.companion.CompanionDeviceManager
import android.companion.ObservingDevicePresenceRequest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.*
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat

/** User-approved radio association and explicit ESP selection. No command entry point. */
class RadioPreparationActivity : ThemedActivity() {
    companion object { const val EXTRA_PROFILE = "radio_profile" }
    private data class PairedRadio(val address: String, val name: String)
    private val store by lazy { SecureStore(this) }
    internal var settingsFactory: () -> RadioPreparationSettings = { RadioPreparationSettings(store) }
    internal var readSetting: (String) -> String? = { store.get(it) }
    internal var loadProfiles: () -> List<BleDeviceProfile> = { DeviceProfileRepository(store).load() }
    private val preferences get() = settingsFactory()
    @get:RequiresApi(33)
    private val manager get() = getSystemService(CompanionDeviceManager::class.java)
    private val colors get() = AppAppearance.colors(this)
    private var pending: RadioPreparationConfig? = null
    private var status: TextView? = null
    private var enable: Button? = null
    private val permissions = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { buildScreen() }
    private val chooser = registerForActivityResult(ActivityResultContracts.StartIntentSenderForResult()) { result ->
        if (Build.VERSION.SDK_INT >= 33 && result.resultCode == RESULT_OK) {
            val association = result.data?.getParcelableExtra(CompanionDeviceManager.EXTRA_ASSOCIATION, AssociationInfo::class.java)
            if (association != null) finishAssociation(association)
            else if (pending != null) {
                pending = null; enable?.isEnabled = true; status?.text = "Android did not return a radio association. Select the radio again."
            }
        } else { pending = null; enable?.isEnabled = true; status?.text = "Radio selection cancelled. Existing settings were kept." }
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        pending = RadioPreparationConfig.decode(savedInstanceState?.getString("pending_radio"))
        buildScreen()
    }
    override fun onSaveInstanceState(outState: Bundle) {
        pending?.let { outState.putString("pending_radio", it.encode()) }
        super.onSaveInstanceState(outState)
    }
    private fun text(value: String) = TextView(this).apply {
        text = value; textSize = 15f; setTextColor(colors.text); setPadding(0, dp(8), 0, dp(8))
    }
    private fun button(label: String, action: () -> Unit) = Button(this).apply {
        text = label; isAllCaps = false; setOnClickListener { action() }
    }
    private fun buildScreen() {
        status = null; enable = null
        val page = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(12), dp(20), dp(24)) }
        val root = ScrollView(this).apply { setBackgroundColor(colors.background); addView(page) }
        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(0, bars.top, 0, bars.bottom); insets
        }
        page.addView(button("Back") { finish() })
        page.addView(text("Connect after radio disconnect").apply { textSize = 22f })
        page.addView(text("When you leave the car, Remote Key connects to the selected device in the background. You still press the button yourself."))
        setContentView(root)
        if (Build.VERSION.SDK_INT < 33 || !packageManager.hasSystemFeature(PackageManager.FEATURE_COMPANION_DEVICE_SETUP)) {
            page.addView(text("This feature requires Android 13 or later and Android companion-device support.")); return
        }
        val current = preferences.config()
        val target = loadProfiles().firstOrNull { it.id == current?.profileId }
        status = text(if (current == null) "Off" else "Enabled: ${current.radioName} → ${target?.displayName ?: "ESP removed"}")
            .also(page::addView)
        if (current != null) {
            val associated = runCatching { manager.myAssociations.any { it.id == current.associationId } }.getOrDefault(false)
            if (!associated) status?.append("\nAndroid association is missing. Select the radio again to enable monitoring.")
            if (target == null || !(target.defaultAddress ?: readSetting(target.addressStoreKey)).equals(current.espAddress, true))
                status?.append("\nESP setup changed. Select the radio and ESP again to resume preparation.")
            page.addView(button("Disable radio automation") {
                preferences.clear()
                WidgetPressService.cancelRadioPreparation(current.associationId)
                stopAssociation(current)
                buildScreen()
            })
        }
        val duration = BackgroundConnectionDuration.fromSaved(readSetting(BackgroundConnectionDuration.STORE_KEY))
        page.addView(text("Connection window: ${duration.label}. Uses App Settings → Background connections. The window starts after radio disconnection and does not renew automatically. Off disables automatic preparation."))
        page.addView(text("Only a real disconnect after a connected radio is observed triggers preparation. Turning Bluetooth off does not trigger it. A reconnect cancels preparation. A notification provides a Disconnect action."))
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED ||
            ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_SCAN) != PackageManager.PERMISSION_GRANTED) {
            page.addView(button("Allow Nearby devices") {
                permissions.launch(arrayOf(Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_SCAN))
            }); return
        }
        buildSelections(page)
    }
    @RequiresApi(33)
    private fun buildSelections(page: LinearLayout) {
        val current = preferences.config()
        val adapter = getSystemService(BluetoothManager::class.java).adapter
        val radios = try {
            adapter?.bondedDevices.orEmpty().filter { it.type != BluetoothDevice.DEVICE_TYPE_LE }
                .map { PairedRadio(it.address, it.name ?: "Bluetooth device") }.sortedBy { it.name }
        } catch (_: SecurityException) {
            status?.text = "Nearby devices permission is required. Reopen this screen to grant it."
            return
        }
        val profiles = loadProfiles().filter { it.type == BleDeviceType.CAR }
        if (radios.isEmpty() || profiles.isEmpty()) {
            page.addView(text(if (radios.isEmpty()) "Pair your car radio in Android Bluetooth settings, then reopen this screen."
                else "Add and configure a standalone ESP device first.")); return
        }
        page.addView(text("Paired car radio"))
        val radioPicker = Spinner(this).apply {
            contentDescription = "Car radio"
            this.adapter = ArrayAdapter(this@RadioPreparationActivity, android.R.layout.simple_spinner_dropdown_item,
                radios.map { "${it.name} (${it.address})" })
            setSelection(radios.indexOfFirst { it.address.equals(current?.radioAddress, true) }.coerceAtLeast(0))
        }.also(page::addView)
        page.addView(text("Standalone ESP"))
        val espPicker = Spinner(this).apply {
            contentDescription = "Standalone ESP"
            this.adapter = ArrayAdapter(this@RadioPreparationActivity, android.R.layout.simple_spinner_dropdown_item, profiles.map { it.displayName })
            setSelection(profiles.indexOfFirst { it.id == (intent.getStringExtra(EXTRA_PROFILE) ?: current?.profileId) }.coerceAtLeast(0))
        }.also(page::addView)
        enable = button("Select radio and enable") {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
                buildScreen(); return@button
            }
            val profile = profiles[espPicker.selectedItemPosition]
            val address = profile.defaultAddress ?: readSetting(profile.addressStoreKey)
            when {
                adapter?.isEnabled != true -> status?.text = "Turn Bluetooth on before selecting the radio."
                readSetting(profile.pskStoreKey).isNullOrBlank() -> status?.text = "Set this ESP's key in Device Settings first."
                readSetting("${profile.pskStoreKey}_pending_change") != null -> status?.text = "Recover the interrupted ESP key change first."
                address == null -> status?.text = "Connect to this ESP once so its Bluetooth address is learned, then return here."
                else -> {
                    val radio = radios[radioPicker.selectedItemPosition]
                    pending = RadioPreparationConfig(1, radio.address, radio.name, profile.id, address)
                    enable?.isEnabled = false
                    val existing = manager.myAssociations.firstOrNull { it.deviceMacAddress?.toString().equals(radio.address, true) }
                    if (existing != null) finishAssociation(existing) else associate(radio.address)
                }
            }
        }.also { it.isEnabled = pending == null; page.addView(it) }
        page.addView(text("On Samsung, confirm Remote Key is not in Deep sleeping apps if events are delayed. Force-stopping the app prevents automatic operation until it is opened again."))
    }
    @RequiresApi(33)
    private fun associate(address: String) {
        val request = AssociationRequest.Builder()
            .addDeviceFilter(BluetoothDeviceFilter.Builder().setAddress(address).build()).setSingleDevice(true).build()
        runCatching {
            manager.associate(request, mainExecutor, object : CompanionDeviceManager.Callback() {
                override fun onAssociationPending(intentSender: android.content.IntentSender) {
                    if (!isFinishing && !isDestroyed) chooser.launch(IntentSenderRequest.Builder(intentSender).build())
                }
                override fun onAssociationCreated(associationInfo: AssociationInfo) { finishAssociation(associationInfo) }
                override fun onFailure(error: CharSequence?) {
                    if (!isDestroyed) { pending = null; enable?.isEnabled = true; status?.text = "Radio association failed: ${error ?: "try again"}" }
                }
            })
        }.onFailure { pending = null; enable?.isEnabled = true; status?.text = "Android could not start radio association. Check Bluetooth and location services, then try again." }
    }
    @RequiresApi(33)
    private fun finishAssociation(association: AssociationInfo) {
        if (isDestroyed || isFinishing) return
        val candidate = pending ?: return
        if (!association.deviceMacAddress?.toString().equals(candidate.radioAddress, true)) return
        val selected = candidate.copy(associationId = association.id)
        val old = preferences.config()
        runCatching {
            if (Build.VERSION.SDK_INT >= 36) manager.startObservingDevicePresence(
                ObservingDevicePresenceRequest.Builder().setAssociationId(association.id).build())
            else { @Suppress("DEPRECATION") manager.startObservingDevicePresence(candidate.radioAddress) }
            preferences.save(selected)
            if (old != null) {
                WidgetPressService.cancelRadioPreparation(old.associationId)
                if (old.associationId != selected.associationId) stopAssociation(old)
            }
            pending = null
            EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "Radio automation enabled for standalone ESP; connection only", deviceId = selected.profileId)
            buildScreen()
        }.onFailure {
            pending = null; enable?.isEnabled = true; status?.text = "Could not enable Android radio monitoring. Existing settings were kept."
            if (old?.associationId != association.id) runCatching { manager.disassociate(association.id) }
        }
    }
    @RequiresApi(33)
    private fun stopAssociation(config: RadioPreparationConfig) {
        RadioPreparationMonitoring.stopAssociation(this, config)
    }
    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()
}
