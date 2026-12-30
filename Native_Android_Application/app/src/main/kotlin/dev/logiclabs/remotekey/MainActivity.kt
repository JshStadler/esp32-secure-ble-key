package dev.logiclabs.remotekey

import android.Manifest
import android.app.AlertDialog
import android.app.KeyguardManager
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.provider.Settings
import android.text.InputType
import android.text.method.LinkMovementMethod
import android.view.Gravity
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Spinner
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.core.net.toUri
import androidx.core.text.HtmlCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import java.util.UUID

class MainActivity : ThemedActivity() {
    private val colors by lazy { AppAppearance.colors(this) }
    private data class DeviceRuntime(
        var psk: String = "",
        var cachedAddress: String? = null,
        var preferCached: Boolean = false,
        var autoConnect: Boolean = true,
        var recordLocation: Boolean = false,
        var state: BleCarKeyClient.State = BleCarKeyClient.State.DISCONNECTED,
        var message: String = "Idle",
        var ready: Boolean = false,
        var hasConnected: Boolean = false,
        var deviceState: String? = null,
        var recoveryRequired: Boolean = false,
    )

    private data class DeviceViews(
        val statusIcon: ImageView,
        val statusText: TextView,
        val actionButton: Button,
    )

    private val store by lazy { SecureStore(this) }
    private val profileRepository by lazy { DeviceProfileRepository(store) }
    private val bluetoothManager by lazy { getSystemService(BluetoothManager::class.java) }
    private val mainHandler = Handler(Looper.getMainLooper())
    private val runtimes = mutableMapOf<String, DeviceRuntime>()
    private val lastDeviceHealth = mutableMapOf<String, TimedDeviceHealth>()
    private val deviceViews = mutableMapOf<String, DeviceViews>()
    private val clients = mutableMapOf<String, BleCarKeyClient>()
    private val clientGenerations = mutableMapOf<String, Int>()
    private val firmwarePanels = mutableSetOf<FirmwareUpdatePanel>()
    private val widgetConnectionOwner = "app:${UUID.randomUUID()}"
    private val accessPanel = AccessPanel(this)
    private var firmwareHealthFetch: (() -> Unit)? = null
    private val profiles = mutableListOf<BleDeviceProfile>()

    private var appForeground = false
    private var initialSetupPending = false
    private var welcomeDialog: AlertDialog? = null
    private var initialSetupDialog: AlertDialog? = null
    private var bluetoothAvailability = BluetoothAvailability.PERMISSION_REQUIRED
    private var bluetoothBanner: LinearLayout? = null
    private var bluetoothBannerText: TextView? = null
    private var bluetoothBannerAction: Button? = null
    private var bluetoothReceiverRegistered = false
    private var pendingBluetoothEnable = false
    private val bluetoothReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
            // A queued off broadcast must still cancel an action if the adapter
            // has already been switched back on before this callback runs.
            when (intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)) {
                BluetoothAdapter.STATE_OFF, BluetoothAdapter.STATE_TURNING_OFF ->
                    refreshBluetoothState(BluetoothAvailability.OFF)
            }
            refreshBluetoothState()
        }
    }
    private var maintenanceDeviceId: String? = null
    private val presses = DevicePressRequests()
    private val otaFeedback = mutableMapOf<String, Any>()
    private var deviceSummary: TextView? = null
    private val dashboardTick = Runnable { if (appForeground) updateAllDeviceViews() }
    private val hasPendingOperations get() = maintenanceDeviceId != null || presses.busy || SharedPressQueue.busy
    private val sharedPressObserver: () -> Unit = {
        // Widget and dashboard actions use one device slot. Yield an idle app
        // client before the widget creates its connection.
        profiles.forEach { profile ->
            if (SharedPressQueue[profile.id]?.source == SharedPressQueue.Source.WIDGET &&
                maintenanceDeviceId != profile.id && clients[profile.id]?.canRestartConnection == true) stopClient(profile.id)
        }
        updateAllDeviceViews()
        mainHandler.post { if (appForeground && !isDestroyed) startForegroundClients() }
    }
    private val backgroundConnectionObserver: () -> Unit = {
        updateAllDeviceViews()
        mainHandler.post { if (appForeground && !isDestroyed) startForegroundClients() }
    }
    private var maintenanceDispatched = false
    private var pendingPskValue: String? = null
    private var pendingPskOnSaved: (() -> Unit)? = null
    private var pendingOtaImage: ByteArray? = null
    private var pendingLocationDeviceId: String? = null
    private var pendingFirmwareProfileId: String? = null
    private var firmwarePickerActive = false
    private var operationGeneration = 0
    private var requireAuthentication = true
    private var authenticated = false
    private var healthDialog: AlertDialog? = null
    private var radioDialog: AlertDialog? = null
    private var healthDeviceId: String? = null
    private var healthFetch: (() -> Unit)? = null
    private val healthRequest = OnDemandHealthRequest()
    private var credentialCallback: ((Boolean) -> Unit)? = null
    private val credentialLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        val callback = credentialCallback
        credentialCallback = null
        callback?.invoke(it.resultCode == RESULT_OK)
    }
    private lateinit var authOverlay: LinearLayout
    private lateinit var dashboardPage: ScrollView
    private lateinit var lockPage: ScrollView
    private fun showLock(locked: Boolean) {
        dashboardPage.visibility = if (locked) View.GONE else View.VISIBLE
        lockPage.visibility = if (locked) View.VISIBLE else View.GONE
        authOverlay.visibility = lockPage.visibility
    }

    private val vibrator: Vibrator by lazy {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            getSystemService(VibratorManager::class.java).defaultVibrator
        } else {
            @Suppress("DEPRECATION")
            getSystemService(Context.VIBRATOR_SERVICE) as Vibrator
        }
    }

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        val enableRequested = pendingBluetoothEnable
        pendingBluetoothEnable = false
        refreshBluetoothState()
        if (hasPermissions()) {
            if (enableRequested) requestBluetoothEnable() else startOrConfigure()
        } else toast("Bluetooth permission is required")
    }

    private val bluetoothEnableLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        refreshBluetoothState()
    }

    private val locationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) { result ->
        val granted = result[Manifest.permission.ACCESS_FINE_LOCATION] == true ||
            result[Manifest.permission.ACCESS_COARSE_LOCATION] == true
        val profile = pendingLocationDeviceId?.let { id -> profiles.firstOrNull { it.id == id } }
        pendingLocationDeviceId = null
        profile?.let {
            runtimes.getValue(it.id).recordLocation = granted
            store.put(it.recordLocationStoreKey, granted.toString())
        }
        toast(
            if (granted && profile != null) "Location recording enabled for ${profile.displayName}"
            else "Location recording remains disabled",
        )
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        toast(if (granted) "Connection notifications enabled" else "Notifications remain off. You can enable them in Android settings; BLE still works.")
    }

    private val firmwareFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        firmwarePickerActive = false
        val profileId = pendingFirmwareProfileId
        pendingFirmwareProfileId = null
        if (uri == null) return@registerForActivityResult
        val image = runCatching { contentResolver.openInputStream(uri)?.use(FirmwareImageReader::read) }.getOrNull()
        when {
            image == null -> toast("Could not read firmware file")
            image.isEmpty() || image.size > 0x1e0000 -> toast("Firmware must be 1 byte to 1,966,080 bytes")
            else -> {
                val profile = profileId?.let { id -> profiles.firstOrNull { it.id == id } }
                if (profile == null) {
                    toast("Device is no longer configured")
                    return@registerForActivityResult
                }
                AppAppearance.dialog(this)
                .setTitle("Update ${profile.displayName} firmware?")
                .setMessage("Transfer ${(image.size + 1023) / 1024} KiB over BLE. Keep the phone near the car and do not remove car power. Only signed firmware from this project is accepted.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Update") { _, _ -> requestCarOta(profile, image) }
                .show()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        setTheme(R.style.Theme_CarKey)
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)

        requireAuthentication = store.get("require_auth") != "false"
        profiles.addAll(profileRepository.load())
        initialSetupPending = profileRepository.needsInitialSetup()
        bluetoothAvailability = BluetoothAvailability.read(this, bluetoothManager)
        loadDeviceSettings()
        setContentView(buildUi())
        ContextCompat.registerReceiver(this, bluetoothReceiver,
            IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED), ContextCompat.RECEIVER_EXPORTED)
        bluetoothReceiverRegistered = true

        if (requireAuthentication) {
            authenticate("Authenticate to access Remote Key") { ok ->
                authenticated = ok
                showLock(!ok)
                if (ok) onAppAuthenticated()
            }
        } else {
            authenticated = true
            showLock(false)
            onAppAuthenticated()
        }
    }

    override fun onDestroy() {
        accessPanel.discardRequest()
        mainHandler.removeCallbacks(dashboardTick)
        SharedPressQueue.unobserve(sharedPressObserver)
        BackgroundDeviceConnections.unobserve(backgroundConnectionObserver)
        firmwarePanels.forEach { it.close() }; firmwarePanels.clear()
        welcomeDialog?.dismiss()
        initialSetupDialog?.dismiss()
        if (bluetoothReceiverRegistered) unregisterReceiver(bluetoothReceiver)
        radioDialog?.dismiss()
        healthDialog?.dismiss()
        BackgroundConnectionService.finish(this, false)
        operationGeneration++
        presses.deviceIds.forEach { id -> presses[id]?.let {
            PressWidgetProvider.publish(this, id, if (it.dispatched) "Unable to confirm — check the device" else "Canceled before sending")
            SharedPressQueue.finish(id, it.session, if (it.dispatched) "Unable to confirm — check the device" else "Canceled before sending", SystemClock.elapsedRealtime())
        } }
        presses.clear()
        maintenanceDeviceId = null
        pendingPskValue = null
        pendingPskOnSaved = null
        stopAllClients()
        super.onDestroy()
    }

    override fun onStart() {
        super.onStart()
        BackgroundConnectionService.finish(this, true)
        appForeground = true
        SharedPressQueue.observe(sharedPressObserver)
        BackgroundDeviceConnections.observe(backgroundConnectionObserver)
        sharedPressObserver()
        startForegroundClients()
    }

    override fun onResume() {
        super.onResume()
        BackgroundConnectionService.finish(this, true)
        refreshBluetoothState()
    }

    override fun onPause() {
        // Start while still visible, before Android's background-start limits apply.
        if (!isFinishing && authenticated && hasPermissions() && clients.isNotEmpty()) {
            val duration = BackgroundConnectionDuration.fromSaved(store.get(BackgroundConnectionDuration.STORE_KEY))
            val operationActive = { hasPendingOperations || firmwarePickerActive || clients.values.any { !it.canRestartConnection } }
            if (duration == BackgroundConnectionDuration.OFF && !operationActive()) stopAllClients()
            else BackgroundConnectionService.begin(this, BackgroundConnectionService.Lease(
                duration = duration,
                busy = operationActive,
                disconnect = {
                    EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "Background connection window ended")
                    presses.deviceIds.forEach { id ->
                        profiles.find { it.id == id }?.let { profile ->
                            finishOperation(profile, false, if (presses[id]?.dispatched == true)
                                "Unable to confirm — background connection ended. Check the device."
                            else "Not sent — background connection ended")
                        }
                    }
                    stopAllClients()
                },
            ))
        }
        super.onPause()
    }

    override fun onStop() {
        accessPanel.close()
        appForeground = false
        mainHandler.removeCallbacks(dashboardTick)
        // Home/Recents hides the UI without revoking an explicit tap. onPause
        // already started the short foreground-service lease for this operation.
        radioDialog?.dismiss()
        healthDialog?.dismiss()
        if (isFinishing) {
            presses.deviceIds.forEach { id ->
                if (presses[id]?.dispatched == false)
                    profiles.find { it.id == id }?.let { finishOperation(it, false, "Canceled before sending") }
            }
            BackgroundConnectionService.finish(this, false)
            stopAllClients()
        }
        super.onStop()
    }

    private fun loadDeviceSettings() {
        val legacyPsk = store.get("psk") ?: ""
        val legacyAddress = store.get("cached_address")
        val legacyPreferCached = store.get("prefer_cached") == "true"
        val legacyRecordLocation = store.get("record_location") == "true"

        profiles.forEach { profile ->
            val runtime = DeviceRuntime(
                psk = store.get(profile.pskStoreKey) ?: if (profile.id == "car") legacyPsk else "",
                recoveryRequired = store.get(pskJournalKey(profile)) != null,
                cachedAddress = store.get(profile.addressStoreKey)
                    ?: if (profile.id == "car") legacyAddress else profile.defaultAddress,
                preferCached = store.get(profile.preferCachedStoreKey)?.toBooleanStrictOrNull()
                    ?: if (profile.id == "car") legacyPreferCached else profile.defaultAddress != null,
                recordLocation = store.get(profile.recordLocationStoreKey)?.toBooleanStrictOrNull()
                    ?: (profile.id == "car" && legacyRecordLocation),
                autoConnect = ConnectionPreferences.shouldAutoConnect(store.get(profile.autoConnectStoreKey), true),
            )
            if (runtime.psk.isEmpty()) runtime.message = "PSK required"
            runtimes[profile.id] = runtime
            // Migrate the original car once. Never copy its credential to another profile.
            if (profile.id == "car" && legacyPsk.isNotEmpty() && store.get(profile.pskStoreKey) == null)
                store.putDurable(profile.pskStoreKey, legacyPsk)
        }
    }

    private fun buildUi(): View {
        deviceViews.clear()
        val background = colors.background
        val surface = colors.surface
        val root = FrameLayout(this).apply { setBackgroundColor(background) }
        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(0, bars.top, 0, bars.bottom)
            insets
        }

        val scroll = ScrollView(this).apply { isFillViewport = true }
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), dp(24))
        }
        scroll.addView(page, FrameLayout.LayoutParams(-1, -2))
        root.addView(scroll, FrameLayout.LayoutParams(-1, -1))

        val bar = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(4), 0, dp(4))
        }
        bar.minimumHeight = dp(72)
        bar.addView(text("Remote Key", 27f, true), LinearLayout.LayoutParams(0, -2, 1f))
        bar.addView(
            iconButton(R.drawable.ic_logs, "Logs") { startActivity(Intent(this, LogActivity::class.java)) },
            LinearLayout.LayoutParams(dp(48), dp(48)),
        )
        bar.addView(
            iconButton(R.drawable.ic_settings, "App settings") { showAppSettings() },
            LinearLayout.LayoutParams(dp(48), dp(48)),
        )
        page.addView(bar, LinearLayout.LayoutParams(-1, -2))

        bluetoothBanner = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(12))
            this.background = rounded(colors.warningSurface, 16f)
        }
        bluetoothBannerText = text("", 15f, true).also { bluetoothBanner!!.addView(it) }
        bluetoothBannerAction = primaryButton("Turn on Bluetooth") { requestBluetoothEnable() }.also {
            bluetoothBanner!!.addView(it, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) })
        }
        page.addView(bluetoothBanner, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) })
        updateBluetoothBanner()

        val heading = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        deviceSummary = text("", 15f, true).also {
            it.setTextColor(colors.secondary)
            heading.addView(it, LinearLayout.LayoutParams(0, -2, 1f))
        }
        if (profiles.isNotEmpty()) {
            heading.addView(Button(this).apply {
                text = getString(R.string.dashboard_add_device)
                isAllCaps = false
                textSize = 14f
                setTextColor(colors.accent)
                this.background = selectableBorderlessBackground()
                minimumHeight = dp(48)
                setOnClickListener { showAddDevice() }
            })
            page.addView(heading, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        }
        profiles.forEach { profile ->
            page.addView(buildDeviceCard(profile, surface), LinearLayout.LayoutParams(-1, -2).apply {
                bottomMargin = dp(16)
            })
        }
        if (profiles.isEmpty()) {
            page.addView(LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                setPadding(dp(24), dp(32), dp(24), dp(24))
                this.background = rounded(surface, 24f)
                addView(ImageView(context).apply {
                    setImageResource(R.drawable.ic_key)
                    imageTintList = ColorStateList.valueOf(colors.accent)
                }, LinearLayout.LayoutParams(dp(56), dp(56)))
                addView(text("Set up your first remote", 21f, true).apply {
                    gravity = Gravity.CENTER
                    setPadding(0, dp(12), 0, dp(8))
                })
                addView(text("Choose a car or gate, then enter the key installed on your device.", 15f, false).apply {
                    setTextColor(colors.secondary)
                    gravity = Gravity.CENTER
                    setPadding(0, 0, 0, dp(24))
                })
                addView(primaryButton("Add device") { showAddDevice() }, LinearLayout.LayoutParams(-1, -2))
                addView(settingRow("Setup and project info") { showProjectInfo() },
                    LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) })
            })
        }

        authOverlay = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(dp(32), dp(32), dp(32), dp(32))
            setBackgroundColor(background)
            addView(ImageView(context).apply { setImageResource(R.drawable.ic_lock); imageTintList = ColorStateList.valueOf(colors.text) }, LinearLayout.LayoutParams(dp(64), dp(64)))
            addView(text("Authentication required", 19f, true).apply {
                gravity = Gravity.CENTER
                setPadding(0, dp(20), 0, dp(16))
            })
            addView(primaryButton("Authenticate") {
                authenticate("Authenticate to access Remote Key") { ok ->
                    authenticated = ok
                    if (ok) {
                        showLock(false)
                        onAppAuthenticated()
                    }
                }
            }, LinearLayout.LayoutParams(-1, -2))
            addView(primaryButton("Privacy policy") { showPrivacyPolicy() },
                LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(12) })
        }
        authOverlay.isClickable = true
        val lockScreen = ScrollView(this).apply {
            isFillViewport = true
            setBackgroundColor(background)
            addView(authOverlay)
        }
        root.addView(lockScreen, FrameLayout.LayoutParams(-1, -1))
        dashboardPage = scroll
        lockPage = lockScreen
        showLock(!authenticated)
        updateAllDeviceViews()
        return root
    }

    private fun buildDeviceCard(profile: BleDeviceProfile, surface: Int): View {
        val details = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val statusIcon = ImageView(this).apply {
            setImageResource(if (profile.supportsLiveState) R.drawable.ic_gate else R.drawable.ic_car)
            setPadding(dp(10), dp(10), dp(10), dp(10))
            background = rounded(androidx.core.graphics.ColorUtils.blendARGB(surface, colors.accent, 0.12f), 16f)
        }
        details.addView(statusIcon, LinearLayout.LayoutParams(dp(48), dp(48)))
        val labels = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), 0, dp(4), 0)
        }
        labels.addView(text(profile.displayName, 19f, true))
        val status = text("Idle", 14f, false).apply {
            setTextColor(colors.secondary)
            setPadding(0, dp(3), 0, 0)
        }
        labels.addView(status)
        details.addView(labels, LinearLayout.LayoutParams(0, -2, 1f))
        details.addView(iconButton(R.drawable.ic_settings, "${profile.displayName} settings") {
            showDeviceSettingsAuthenticated(profile)
        }.apply { imageTintList = ColorStateList.valueOf(colors.secondary) },
            LinearLayout.LayoutParams(dp(48), dp(48)))

        val action = primaryButton("Press") { requestPress(profile) }.apply {
            textSize = 17f
            setTypeface(typeface, Typeface.BOLD)
            val fill = rounded(colors.accent, 16f)
            background = android.graphics.drawable.RippleDrawable(
                ColorStateList.valueOf(androidx.core.graphics.ColorUtils.setAlphaComponent(colors.onAccent, 56)), fill, null)
        }
        val card = DeviceCardLayout(this, details, action, status, hasSettings = true).apply {
            background = rounded(surface, 24f)
            setPadding(dp(18), dp(18), dp(18), dp(18))
        }
        deviceViews[profile.id] = DeviceViews(statusIcon, status, action)
        return card
    }

    private fun requestPermissionsAndStart() {
        if (hasPermissions()) startOrConfigure() else permissionLauncher.launch(requiredPermissions())
    }

    private fun onAppAuthenticated() {
        when {
            initialSetupPending -> {
                if (initialSetupDialog == null && welcomeDialog == null) showProjectInfo(firstLaunch = true)
            }
            profiles.isNotEmpty() -> requestPermissionsAndStart()
            else -> refreshBluetoothState()
        }
    }

    private fun showInitialSetup() {
        if (initialSetupDialog != null || isFinishing || isDestroyed) return
        val types = arrayOf(BleDeviceType.CAR, BleDeviceType.ESPHOME_ACCESS)
        val selected = booleanArrayOf(false, false)
        val labels = arrayOf("Standalone device (e.g. car remote)", "ESPHome device (e.g. gate or door)")
        val dialog = AppAppearance.dialog(this)
            .setTitle("Choose your device types")
            .setMultiChoiceItems(labels, selected) { _, which, checked ->
                selected[which] = checked
                initialSetupDialog?.getButton(AlertDialog.BUTTON_POSITIVE)?.isEnabled = selected.any { it }
            }
            .setNeutralButton("Help", null)
            .setNegativeButton("Set up later") { _, _ -> completeInitialSetup(emptyList()) }
            .setPositiveButton("Continue") { _, _ ->
                completeInitialSetup(types.filterIndexed { index, _ -> selected[index] }.map { type ->
                    BleDeviceProfiles.create(type, displayName = if (type == BleDeviceType.CAR) "Standalone device" else "ESPHome device")
                })
            }
            .setCancelable(false)
            .create()
        initialSetupDialog = dialog
        dialog.setOnDismissListener { initialSetupDialog = null }
        dialog.show()
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled = false
        // Keep the device selection intact while the guide is open.
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener { showProjectInfo() }
    }

    private fun completeInitialSetup(selectedProfiles: List<BleDeviceProfile>) {
        profileRepository.save(selectedProfiles)
        initialSetupPending = false
        profiles.addAll(selectedProfiles)
        loadDeviceSettings()
        rebuildUi()
        if (profiles.isNotEmpty()) requestPermissionsAndStart() else refreshBluetoothState()
    }

    private fun updateBluetoothBanner() {
        bluetoothBanner?.visibility = if (bluetoothAvailability == BluetoothAvailability.AVAILABLE) View.GONE else View.VISIBLE
        bluetoothBannerText?.text = bluetoothAvailability.message
        bluetoothBannerAction?.apply {
            text = bluetoothAvailability.actionLabel
            visibility = if (bluetoothAvailability.actionLabel == null) View.GONE else View.VISIBLE
        }
    }

    private fun requestBluetoothEnable() {
        if (!hasPermissions()) {
            pendingBluetoothEnable = true
            permissionLauncher.launch(requiredPermissions())
            return
        }
        refreshBluetoothState()
        if (bluetoothAvailability != BluetoothAvailability.OFF) return
        runCatching { bluetoothEnableLauncher.launch(Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE)) }
            .onFailure {
                runCatching { startActivity(Intent(Settings.ACTION_BLUETOOTH_SETTINGS)) }
                    .onFailure { toast("Turn on Bluetooth in Android settings") }
            }
    }

    private fun refreshBluetoothState(unavailableState: BluetoothAvailability? = null) {
        bluetoothAvailability = unavailableState ?: BluetoothAvailability.read(this, bluetoothManager)
        if (bluetoothAvailability != BluetoothAvailability.AVAILABLE) {
            val message = bluetoothAvailability.message ?: "Bluetooth is unavailable"
            maintenanceDeviceId?.let { id -> profiles.firstOrNull { it.id == id }?.let { profile ->
                when {
                    pendingPskValue != null -> finishPskUpdate(profile, false, "$message — key change interrupted")
                    pendingOtaImage != null -> finishOtaOperation(profile, false, "$message — firmware update interrupted")
                    else -> Unit
                }
            } }
            presses.deviceIds.forEach { id -> profiles.firstOrNull { it.id == id }?.let { profile ->
                finishOperation(profile, false, if (presses[id]?.dispatched == true)
                    "Unable to confirm — $message. Check the device." else "Not sent — $message")
            } }
            stopAllClients()
            BackgroundConnectionService.finish(this, false)
        }
        updateBluetoothBanner()
        updateAllDeviceViews()
        if (bluetoothAvailability == BluetoothAvailability.AVAILABLE) {
            clients.filterValues { !it.isRunning }.keys.toList().forEach(::stopClient)
            startForegroundClients()
        }
    }

    private fun requireBluetoothAvailable(): Boolean {
        refreshBluetoothState()
        if (bluetoothAvailability == BluetoothAvailability.AVAILABLE) return true
        toast(bluetoothAvailability.message ?: "Bluetooth is unavailable")
        return false
    }

    private fun startOrConfigure() {
        startForegroundClients()
    }

    private fun requestPress(profile: BleDeviceProfile) {
        val shared = SharedPressQueue[profile.id]
        if (shared != null) {
            if (!shared.dispatched) SharedPressQueue.cancel(profile.id, shared.id)
            return
        }
        if (presses[profile.id]?.dispatched == false) {
            finishOperation(profile, false, "Canceled before sending"); return
        }
        if (!authenticated) {
            showLock(true)
            return
        }
        val runtime = runtimes.getValue(profile.id)
        if (runtime.psk.isEmpty() && !runtime.recoveryRequired) {
            if (!hasPendingOperations) showDevicePskDialog(profile)
            return
        }
        if (!hasPermissions()) {
            permissionLauncher.launch(requiredPermissions())
            return
        }
        if (!requireBluetoothAvailable()) return
        if (store.get(pskJournalKey(profile)) != null) {
            if (!hasPendingOperations) recoverPskChange(profile)
            return
        }
        if (maintenanceDeviceId != null) {
            toast("Another BLE action is already running")
            return
        }

        otaFeedback.remove(profile.id)
        // An explicit authenticated tap can reuse the prepared connection and its queue.
        if (WidgetPressService.requestDashboardPress(profile.id, authenticated)) return

        val timeout = PressConnectionTimeout.milliseconds(store.get(PressConnectionTimeout.STORE_KEY))
        val request = presses.begin(profile.id, android.os.SystemClock.elapsedRealtime(), timeout) ?: return
        if (!SharedPressQueue.begin(profile.id, request.session, SharedPressQueue.Source.APP, request.deadline) {
            if (presses[profile.id] === request) finishOperation(profile, false, "Canceled before sending")
        }) { presses.finish(profile.id); return }
        EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "Dashboard press queued; connection deadline ${timeout / 1_000}s",
            deviceId = profile.id, deviceName = profile.displayName)
        PressWidgetProvider.publish(this, profile.id, "Connecting…", true, request.session)
        updateAllDeviceViews()

        if (runtime.ready) dispatchPress(profile)
        else {
            runtime.state = BleCarKeyClient.State.CONNECTING
            runtime.message = "Connecting (up to ${DurationInput.label(timeout / 1_000)})… Tap Cancel to stop."
            updateDeviceView(profile.id)
            ensureClient(profile)
            clients[profile.id]?.prioritizePress()
        }
        mainHandler.postDelayed({
            if (presses[profile.id] === request && !request.dispatched)
                finishOperation(profile, false, "Not sent — connection timed out")
        }, timeout)
    }

    private fun dispatchPress(profile: BleDeviceProfile) {
        val request = presses[profile.id] ?: return
        if (request.dispatched) return
        if (!request.claim(android.os.SystemClock.elapsedRealtime())) {
            finishOperation(profile, false, "Not sent — connection timed out")
            return
        }
        if (!SharedPressQueue.markDispatched(profile.id, request.session)) {
            finishOperation(profile, false, "Not sent — request no longer queued"); return
        }
        PressWidgetProvider.publish(this, profile.id, "Sending…", true)
        runtimes.getValue(profile.id).message = "Pressing…"
        updateDeviceView(profile.id)
        clients[profile.id]?.press()
        mainHandler.postDelayed({
            if (presses[profile.id] === request) finishOperation(profile, false, "Unable to confirm — check the device")
        }, request.resultDelay(android.os.SystemClock.elapsedRealtime()))
    }

    private fun listenerFor(profile: BleDeviceProfile, generation: Int) = object : BleCarKeyClient.Listener {
        private fun current() = clientGenerations[profile.id] == generation && clients.containsKey(profile.id)
        override fun onState(state: BleCarKeyClient.State, message: String) = runOnUiThread {
            if (!current()) return@runOnUiThread
            PressWidgetProvider.connection(this@MainActivity, profile.id, widgetConnectionOwner, state == BleCarKeyClient.State.CONNECTED)
            EventLog.add(this@MainActivity, EventLog.Kind.DIAGNOSTIC, "${profile.displayName} ${state.name}: $message", deviceId = profile.id, deviceName = profile.displayName)
            val runtime = runtimes.getValue(profile.id)
            runtime.state = state
            runtime.message = ConnectionStatusText.label(state, message, runtime.hasConnected)
            if (state != BleCarKeyClient.State.CONNECTED) {
                runtime.ready = false
                runtime.deviceState = null
            }
            firmwarePanels.forEach { it.refreshInstalled() }
            updateDeviceView(profile.id)
            if (state == BleCarKeyClient.State.DISCONNECTED && message == BleCarKeyClient.UPDATE_REQUIRED &&
                presses[profile.id]?.dispatched == false) {
                finishOperation(profile, false, "Not sent — $message")
            }
            if (message.contains("scan fallback")) {
                mainHandler.post { clients[profile.id]?.scanFallback() }
            }
        }

        override fun onDiagnostic(message: String) {
            if (!current()) return
            EventLog.add(this@MainActivity, EventLog.Kind.DIAGNOSTIC, "${profile.displayName}: $message", deviceId = profile.id, deviceName = profile.displayName)
        }

        override fun onReadyChanged(ready: Boolean) = runOnUiThread {
            if (!current()) return@runOnUiThread
            val runtime = runtimes.getValue(profile.id)
            runtime.ready = ready
            firmwarePanels.forEach { it.refreshInstalled() }
            if (ready) {
                runtime.hasConnected = true
                runtime.message = "Ready"
            }
            updateDeviceView(profile.id)
            if (ready && healthDeviceId == profile.id && !hasPendingOperations) healthFetch?.invoke()
            if (ready && !hasPendingOperations) accessPanel.connectionReady()
            if (ready && !hasPendingOperations) firmwareHealthFetch?.invoke()
            if (ready && maintenanceDeviceId == profile.id && !maintenanceDispatched) {
                maintenanceDispatched = true
                runtime.message = when {
                    pendingOtaImage != null -> "Preparing firmware update..."
                    pendingPskValue != null -> "Updating ESP PSK..."
                    else -> "Pressing…"
                }
                updateDeviceView(profile.id)
                when {
                    pendingOtaImage != null -> clients[profile.id]?.startOta(pendingOtaImage!!)
                    pendingPskValue != null -> {
                        if (clients[profile.id]?.updatePsk(pendingPskValue!!) != true) {
                            finishPskUpdate(profile, false, "ESP firmware does not support PSK updates")
                        }
                    }
                    else -> Unit
                }
            }
            if (ready) dispatchPress(profile)
        }

        override fun onDeviceAddress(address: String) {
            if (!current()) return
            val runtime = runtimes.getValue(profile.id)
            runtime.cachedAddress = address
            store.put(profile.addressStoreKey, address)
        }

        override fun onDeviceState(state: String) = runOnUiThread {
            if (!current()) return@runOnUiThread
            val normalized = state.trim().lowercase().replaceFirstChar { it.uppercase() }
            runtimes.getValue(profile.id).deviceState = normalized
            PressWidgetProvider.deviceState(this@MainActivity, profile.id, widgetConnectionOwner, state)
            updateDeviceView(profile.id)
        }

        override fun onCheckingReceipt() = runOnUiThread {
            if (!current()) return@runOnUiThread
            val request = presses[profile.id] ?: return@runOnUiThread
            SharedPressQueue.checking(profile.id, request.session)
            PressWidgetProvider.publish(this@MainActivity, profile.id, "Checking result…", true)
        }

        override fun onCommandResult(success: Boolean, message: String) = runOnUiThread {
            if (!current()) return@runOnUiThread
            finishOperation(profile, success, message)
        }

        override fun onPskUpdateResult(success: Boolean, message: String) = runOnUiThread {
            if (!current()) return@runOnUiThread
            finishPskUpdate(profile, success, message)
        }

        override fun onOtaProgress(sent: Int, total: Int) = runOnUiThread {
            if (!current()) return@runOnUiThread
            val percent = if (total == 0) 0 else sent * 100 / total
            runtimes.getValue(profile.id).message = "Updating firmware: $percent%"
            updateDeviceView(profile.id)
        }

        override fun onOtaResult(success: Boolean, message: String) = runOnUiThread {
            if (!current()) return@runOnUiThread
            finishOtaOperation(profile, success, message)
        }
    }

    private fun finishOperation(profile: BleDeviceProfile, success: Boolean, message: String) {
        val completed = presses.finish(profile.id) ?: return
        // Discard the old connection's callbacks after an uncertain result before
        // accepting another tap on this device. Other devices keep their clients.
        if (!success && completed.dispatched && !message.startsWith("Not sent")) stopClient(profile.id)
        PressWidgetProvider.publish(this, profile.id, if (success) "Pressed" else message)
        SharedPressQueue.finish(profile.id, completed.session, message, SystemClock.elapsedRealtime())
        updateAllDeviceViews()

        EventLog.add(
            this,
            EventLog.Kind.DIAGNOSTIC,
            if (success) "${profile.displayName} command completed tapToResultMs=${completed.elapsed(SystemClock.elapsedRealtime())}" else "${profile.displayName} command failed: $message",
            deviceId = profile.id,
            deviceName = profile.displayName,
        )
        if (success) {
            EventLog.addSessionPress(this, "${profile.displayName} remote button pressed", completed.session, profile.id, profile.displayName)
            captureOperationLocation(profile, completed.session)
            vibrateSuccess()
        } else if (!success) {
            vibrateFailure()
        }
    }

    private fun requestCarPskUpdate(profile: BleDeviceProfile, newPsk: String, onSaved: () -> Unit) {
        if (!hasPermissions()) {
            toast("Bluetooth permission is required")
            return
        }
        if (!requireBluetoothAvailable()) return
        if (hasPendingOperations) {
            toast("Another BLE action is already running")
            return
        }

        val runtime = runtimes.getValue(profile.id)
        if (store.get(pskJournalKey(profile)) != null) {
            toast("Recover the previous PSK change first"); return
        }
        if (clients[profile.id]?.supportsSafePskUpdate != true) {
            toast("Connect to Car firmware 3.0 or later before changing its PSK"); return
        }
        try {
            store.putDurable(pskJournalKey(profile), org.json.JSONObject()
                .put("old", runtime.psk).put("candidate", newPsk).toString())
        } catch (_: Exception) {
            toast("Could not save recovery keys. No change was sent."); return
        }
        operationGeneration++
        val generation = operationGeneration
        maintenanceDeviceId = profile.id
        pendingPskValue = newPsk
        pendingPskOnSaved = onSaved
        pendingOtaImage = null
        maintenanceDispatched = false
        updateAllDeviceViews()
        runtime.message = if (runtime.ready) "Updating device PSK..." else "Connecting to update device PSK..."
        updateDeviceView(profile.id)

        if (runtime.ready) {
            maintenanceDispatched = true
            if (clients[profile.id]?.updatePsk(newPsk) != true) {
                finishPskUpdate(profile, false, "This firmware does not support PSK updates")
                return
            }
        } else {
            ensureClient(profile)
        }

        mainHandler.postDelayed({
            if (generation == operationGeneration && pendingPskValue != null) {
                stopClient(profile.id)
                finishPskUpdate(profile, false, "PSK update timed out")
            }
        }, 18_000)
    }

    private fun finishPskUpdate(profile: BleDeviceProfile, success: Boolean, message: String) {
        val newPsk = pendingPskValue ?: return
        if (maintenanceDeviceId != profile.id) return
        val onSaved = pendingPskOnSaved
        pendingPskValue = null
        pendingPskOnSaved = null
        maintenanceDeviceId = null
        maintenanceDispatched = false
        operationGeneration++

        var saved = success
        if (success) {
            try {
                savePsk(profile, newPsk, restartClient = false)
                store.removeDurable(pskJournalKey(profile))
            } catch (_: Exception) { saved = false }
        }
        val runtime = runtimes.getValue(profile.id)
        runtime.recoveryRequired = !saved
        runtime.message = if (saved) message else "PSK recovery required — both keys retained in Device Settings"
        updateDeviceView(profile.id)
        updateAllDeviceViews()
        EventLog.add(this, EventLog.Kind.DIAGNOSTIC, message, deviceId = profile.id, deviceName = profile.displayName)
        if (saved) {
            vibrateSuccess()
            toast("${profile.displayName} and phone PSK updated")
            onSaved?.invoke()
        } else {
            vibrateFailure()
            toast(message)
        }
    }

    private fun requestCarOta(profile: BleDeviceProfile, image: ByteArray) {
        if (!hasPermissions()) {
            toast("Bluetooth permission is required")
            return
        }
        if (!requireBluetoothAvailable()) return
        val runtime = runtimes.getValue(profile.id)
        if (runtime.psk.isEmpty()) {
            showDevicePskDialog(profile) { requestCarOta(profile, image) }
            return
        }
        if (hasPendingOperations) {
            toast("Another BLE action is already running")
            return
        }

        operationGeneration++
        val generation = operationGeneration
        maintenanceDeviceId = profile.id
        pendingPskValue = null
        pendingPskOnSaved = null
        pendingOtaImage = image
        maintenanceDispatched = false
        updateAllDeviceViews()
        runtime.state = BleCarKeyClient.State.CONNECTING
        runtime.message = "Connecting for firmware update..."
        updateDeviceView(profile.id)
        val client = clients[profile.id]
        if (runtime.ready && client != null) {
            maintenanceDispatched = true
            runtime.message = "Preparing firmware update..."
            updateDeviceView(profile.id)
            EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "${profile.displayName}: OTA dispatched on ready connection", deviceId = profile.id, deviceName = profile.displayName)
            client.startOta(image)
        } else if (client?.requestFreshChallenge() == true) {
            runtime.message = "Preparing secure firmware connection..."
            updateDeviceView(profile.id)
        } else {
            if (client != null) stopClient(profile.id)
            ensureClient(profile)
        }

        mainHandler.postDelayed({
            if (generation == operationGeneration && pendingOtaImage != null && !maintenanceDispatched) {
                finishOtaOperation(profile, false, "Could not prepare the BLE firmware connection")
            }
        }, 20_000L)

        mainHandler.postDelayed({
            if (generation == operationGeneration && pendingOtaImage != null) {
                finishOtaOperation(profile, false, "Firmware update timed out")
            }
            // Per-chunk and validation watchdogs detect a genuinely stalled link.
            // Keep this only as a generous whole-operation failsafe so an active,
            // low-throughput transfer is never aborted at an arbitrary percentage.
        }, 30 * 60 * 1000L)
    }

    private fun finishOtaOperation(profile: BleDeviceProfile, success: Boolean, message: String) {
        if (maintenanceDeviceId != profile.id || pendingOtaImage == null) return
        pendingOtaImage = null
        maintenanceDeviceId = null
        maintenanceDispatched = false
        operationGeneration++
        val runtime = runtimes.getValue(profile.id)
        runtime.message = message
        updateDeviceView(profile.id)
        updateAllDeviceViews()
        EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "ESP firmware update ${if (success) "completed" else "failed"}: $message", deviceId = profile.id, deviceName = profile.displayName)
        if (success) vibrateSuccess() else vibrateFailure()
        val completedGeneration = operationGeneration
        val completedFeedback = Any().also { otaFeedback[profile.id] = it }
        mainHandler.postDelayed({
            if (completedGeneration != operationGeneration || otaFeedback[profile.id] !== completedFeedback) return@postDelayed
            stopClient(profile.id)
            if (appForeground) mainHandler.postDelayed({
                if (completedGeneration == operationGeneration && otaFeedback[profile.id] === completedFeedback) ensureClient(profile)
            }, 2_000L)
        }, if (success) 300L else 1_500L)
    }

    private fun startForegroundClients() {
        if (!appForeground || !authenticated || initialSetupPending || !hasPermissions() ||
            BluetoothAvailability.read(this, bluetoothManager) != BluetoothAvailability.AVAILABLE) return
        profiles.forEach { profile ->
            val runtime = runtimes.getValue(profile.id)
            if (runtime.autoConnect && runtime.psk.isNotEmpty() && runtime.message != BleCarKeyClient.UPDATE_REQUIRED) ensureClient(profile)
        }
    }

    private fun ensureClient(profile: BleDeviceProfile, forceScan: Boolean = false) {
        if (SharedPressQueue[profile.id]?.source == SharedPressQueue.Source.WIDGET) return
        if (clients[profile.id]?.isRunning == false) {
            EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "Discarding stopped BLE client before reconnect",
                deviceId = profile.id, deviceName = profile.displayName)
            stopClient(profile.id)
        }
        if (!appForeground || !authenticated || !hasPermissions() || clients.containsKey(profile.id) ||
            BluetoothAvailability.read(this, bluetoothManager) != BluetoothAvailability.AVAILABLE) return
        if (store.get(pskJournalKey(profile)) != null && pendingPskValue == null) return
        val runtime = runtimes.getValue(profile.id)
        if (runtime.psk.isEmpty()) return
        if (BackgroundDeviceConnections[profile.id] != null) {
            if (maintenanceDeviceId == profile.id || healthDeviceId == profile.id || forceScan)
                WidgetPressService.releaseIdleConnection(profile.id)
            if (BackgroundDeviceConnections[profile.id] != null) return
        }
        runtime.state = BleCarKeyClient.State.CONNECTING
        runtime.message = "Connecting..."
        updateDeviceView(profile.id)
        val generation = (clientGenerations[profile.id] ?: 0) + 1
        clientGenerations[profile.id] = generation
        val client = BleCarKeyClient(this, bluetoothManager, profile, listenerFor(profile, generation))
        clients[profile.id] = client
        BackgroundDeviceConnections.registerAppClient(profile.id, widgetConnectionOwner,
            canYield = { presses[profile.id] == null && maintenanceDeviceId != profile.id &&
                healthDeviceId != profile.id && !firmwarePickerActive && client.canRestartConnection },
            release = { stopClient(profile.id) })
        client.start(runtime.psk, runtime.cachedAddress ?: profile.defaultAddress, runtime.preferCached && !forceScan)
    }

    private fun restartDeviceConnection(profile: BleDeviceProfile, rescan: Boolean): Boolean {
        if (hasPendingOperations || firmwarePickerActive || clients[profile.id]?.canRestartConnection == false) {
            toast("Finish the current Bluetooth operation before reconnecting")
            return false
        }
        if (!requireBluetoothAvailable()) return false
        if (runtimes.getValue(profile.id).psk.isEmpty()) { toast("Set this device's PSK first"); return false }
        if (store.get(pskJournalKey(profile)) != null) { toast("Recover the interrupted PSK change first"); return false }
        WidgetPressService.releaseIdleConnection(profile.id)
        stopClient(profile.id)
        EventLog.add(this, EventLog.Kind.DIAGNOSTIC, if (rescan) "Manual rescan requested" else "Manual reconnect requested",
            deviceId = profile.id, deviceName = profile.displayName)
        // Rescan bypasses the direct-connect shortcut; explicit target addresses
        // remain pinned so another device using the same service cannot be selected.
        ensureClient(profile, forceScan = rescan)
        return clients.containsKey(profile.id)
    }

    private fun stopClient(deviceId: String) {
        BackgroundDeviceConnections.unregisterAppClient(deviceId, widgetConnectionOwner)
        PressWidgetProvider.connection(this, deviceId, widgetConnectionOwner, false)
        clientGenerations[deviceId] = (clientGenerations[deviceId] ?: 0) + 1
        clients.remove(deviceId)?.stop(true)
        runtimes[deviceId]?.apply {
            ready = false
            hasConnected = false
            state = BleCarKeyClient.State.DISCONNECTED
            message = "Idle"
        }
        updateDeviceView(deviceId)
    }

    private fun stopAllClients() {
        clients.keys.toList().forEach(::stopClient)
    }

    private fun updateAllDeviceViews() {
        profiles.forEach { updateDeviceView(it.id) }
        mainHandler.removeCallbacks(dashboardTick)
        if (!appForeground) return
        val now = SystemClock.elapsedRealtime()
        // One foreground timer, independent of the BLE operation deadlines.
        if (profiles.any {
                val outcome = SharedPressQueue.outcome(it.id, now)
                SharedPressQueue[it.id]?.dispatched == false ||
                    (outcome != null && !outcome.startsWith("Unable to confirm"))
            }) mainHandler.postDelayed(dashboardTick, 1_000)
    }

    private fun updateDeviceView(deviceId: String) {
        val runtime = runtimes[deviceId] ?: return
        val views = deviceViews[deviceId] ?: return
        val background = BackgroundDeviceConnections[deviceId]
        val now = SystemClock.elapsedRealtime()
        val pending = SharedPressQueue[deviceId]
        val card = RemoteCardState.describe(
            available = bluetoothAvailability == BluetoothAvailability.AVAILABLE,
            configured = runtime.psk.isNotEmpty(), recover = runtime.recoveryRequired,
            state = runtime.state, ready = runtime.ready, message = runtime.message,
            gate = runtime.deviceState, automatic = runtime.autoConnect, background = background,
            pending = pending, feedback = SharedPressQueue.outcome(deviceId, now), now = now,
            maintenance = maintenanceDeviceId != null, updating = maintenanceDeviceId == deviceId,
        )
        val tone = when (card.tone) {
            RemoteCardState.Tone.IDLE -> colors.secondary
            RemoteCardState.Tone.READY -> colors.success
            RemoteCardState.Tone.WAITING -> colors.warning
            RemoteCardState.Tone.ERROR -> colors.error
        }
        if (views.statusText.text != card.status) views.statusText.text = card.status
        views.statusText.setTextColor(tone)
        views.statusIcon.imageTintList = ColorStateList.valueOf(tone)
        views.actionButton.apply {
            if (text != card.action) text = card.action
            contentDescription = getString(
                R.string.dashboard_action, card.action,
                profiles.firstOrNull { it.id == deviceId }?.displayName.orEmpty()
            )
            isEnabled = card.enabled
            alpha = if (isEnabled) 1f else 0.5f
        }
        val count = profiles.count {
            runtimes[it.id]?.ready == true || BackgroundDeviceConnections[it.id]?.ready == true
        }
        deviceSummary?.text = getString(R.string.dashboard_ready, count, profiles.size)
    }

    private fun showDeviceSettingsAuthenticated(profile: BleDeviceProfile) {
        if (hasPendingOperations) {
            toast(if (pendingOtaImage != null) "Finish the firmware update before changing settings" else "Finish the current BLE action first")
            return
        }
        authenticate("Authenticate to edit ${profile.displayName} settings") { ok ->
            if (ok) showDeviceSettings(profile)
        }
    }

    private fun showDevicePskDialog(profile: BleDeviceProfile, onSaved: () -> Unit = {}) {
        authenticate("Authenticate to edit ${profile.displayName} PSK") { ok ->
            if (ok) showPskEditor(
                profile,
                recovery = profile.supportsRemotePskUpdate && runtimes.getValue(profile.id).psk.isNotEmpty(),
                onSaved,
            )
        }
    }

    private fun showDeviceHealth(profile: BleDeviceProfile) {
        if (!requireBluetoothAvailable()) return
        healthDialog?.dismiss()
        val content = text("Connecting for device health…", 15f, false).apply {
            setLineSpacing(dp(3).toFloat(), 1f)
            setPadding(dp(24), dp(16), dp(24), dp(16))
            setTextIsSelectable(true)
        }
        val scroll = ScrollView(this).apply { addView(content) }
        val dialog = AppAppearance.dialog(this)
            .setTitle("${profile.displayName} Health")
            .setView(scroll)
            .setPositiveButton("Close", null)
            .setNeutralButton("Refresh", null)
            .setNegativeButton("Radio settings", null)
            .create()
        healthDialog = dialog
        healthDeviceId = profile.id
        dialog.setOnDismissListener {
            healthRequest.cancel()
            clients[profile.id]?.cancelDeviceHealth()
            healthFetch = null
            healthDeviceId = null
            healthDialog = null
        }
        dialog.show()
        val refresh = dialog.getButton(AlertDialog.BUTTON_NEUTRAL)
        val tune = dialog.getButton(AlertDialog.BUTTON_NEGATIVE).apply { isEnabled = false }
        var currentRadio: RadioSettings? = null
        var connectionsStayHigh = false
        var expectedRadio: RadioSettings? = null
        fun showResult(token: Int, snapshot: DeviceHealth?, error: String?) {
            if (!dialog.isShowing || !healthRequest.complete(token)) return
            if (snapshot != null) lastDeviceHealth[profile.id] = TimedDeviceHealth(snapshot, android.os.SystemClock.elapsedRealtime())
            content.text = snapshot?.summary(colors) ?: error ?: "Health data unavailable"
            if (snapshot != null && expectedRadio != null && snapshot.radio != expectedRadio) {
                content.text = "The ESP reports different advertising settings. Review the current values below.\n\n${content.text}"
            }
            expectedRadio = null
            currentRadio = snapshot?.radio
            connectionsStayHigh = snapshot?.connectionPowerHeldHigh == true
            tune.isEnabled = currentRadio != null && snapshot?.otaState != "pending"
            refresh.isEnabled = true
            if (snapshot != null) EventLog.add(this, EventLog.Kind.DIAGNOSTIC,
                "Device health snapshot: ${snapshot.display()}", deviceId = profile.id, deviceName = profile.displayName)
        }
        healthFetch = {
            if (appForeground && dialog.isShowing && runtimes[profile.id]?.ready == true && !hasPendingOperations) {
                val token = healthRequest.takeWhenReady()
                if (token != null) {
                    val client = clients[profile.id]
                    if (client == null) showResult(token, null, "Device disconnected. Tap Refresh to retry.")
                    else client.requestDeviceHealth { snapshot, error -> showResult(token, snapshot, error) }
                }
            }
        }
        fun request() {
            val token = healthRequest.begin()
            refresh.isEnabled = false
            tune.isEnabled = false
            content.text = "Connecting for device health…"
            if (runtimes[profile.id]?.psk.isNullOrEmpty()) {
                showResult(token, null, "Set this device's PSK before requesting health data.")
                return
            }
            ensureClient(profile)
            healthFetch?.invoke()
            mainHandler.postDelayed({
                showResult(token, null, "Could not fetch device health. Check Bluetooth and proximity, then tap Refresh.")
            }, 25_000)
        }
        refresh.setOnClickListener { request() }
        tune.setOnClickListener {
            currentRadio?.let { settings ->
                showRadioSettings(profile, settings, connectionsStayHigh) { saved ->
                    expectedRadio = saved
                    request() // Read back only in response to the explicit Save action.
                }
            }
        }
        request() // The only automatic fetch: opening this dialog explicitly requests it.
    }

    private fun showRadioSettings(profile: BleDeviceProfile, current: RadioSettings, connectionsStayHigh: Boolean, onSaved: (RadioSettings) -> Unit) {
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(12), dp(24), dp(12))
        }
        fun input(label: String, initial: String): EditText {
            layout.addView(sectionLabel(label))
            return EditText(this).apply {
                setText(initial)
                setTextColor(colors.text)
                inputType = InputType.TYPE_CLASS_TEXT
                keyListener = android.text.method.DigitsKeyListener.getInstance("0123456789.-")
                layout.addView(this, LinearLayout.LayoutParams(-1, -2))
            }
        }
        val recent = input("Recent activity interval (ms)", current.recentText())
        val inactive = input("Inactive interval (ms)", current.inactiveText())
        val seconds = input("Inactivity before slowing (seconds)", current.idleSeconds.toString())
        fun powerInput(label: String, initial: Int): Spinner {
            layout.addView(sectionLabel(label))
            return Spinner(this).apply {
                adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item,
                    RadioSettings.TX_POWER_LEVELS.map {
                        val level = "${if (it > 0) "+" else ""}$it dBm"
                        if (it == RadioSettings.DEFAULT_POWER_DBM) "$level (default)" else level
                    })
                setSelection(RadioSettings.TX_POWER_LEVELS.indexOf(initial))
                layout.addView(this, LinearLayout.LayoutParams(-1, -2))
            }
        }
        val power = current.txPowerDbm?.let {
            powerInput(if (current.idleTxPowerDbm == null) "ESP transmit power (dBm)" else if (connectionsStayHigh) "Connected / recent advertising power (dBm)" else "Recent-activity transmit power (dBm)", it)
        }
        val idlePower = current.idleTxPowerDbm?.let { powerInput(if (connectionsStayHigh) "Inactive advertising power (dBm)" else "Inactive transmit power (dBm)", it) }
        layout.addView(text(when {
            power == null -> "Update the car firmware to adjust transmit power."
            idlePower == null -> "This controller uses one power level. Update the firmware to set a separate idle advertising power."
            !connectionsStayHigh -> "This controller also lowers connection power when idle. Update the firmware to keep connected links at the recent power level."
            else -> "Both power levels default to +${RadioSettings.DEFAULT_POWER_DBM} dBm for range. After inactivity, advertising slows down. Lowering inactive power can reduce how often the gate detects the car."
        }, 13f, false).apply { setTextColor(colors.secondary) })
        layout.addView(text("Enter 20–2000 ms as a number or range (50-100). Use multiples of 0.625 ms. The inactive interval must be at least as long. The timer accepts 5–3600 seconds. Changes persist on the ESP.", 13f, false).apply {
            setTextColor(colors.secondary)
            setPadding(0, dp(8), 0, 0)
        })
        val status = text("", 14f, false).apply { setPadding(0, dp(12), 0, 0) }
        layout.addView(status)
        val dialog = AppAppearance.dialog(this)
            .setTitle("${profile.displayName} Radio settings")
            .setView(ScrollView(this).apply { addView(layout) })
            .setNegativeButton("Cancel", null)
            .setNeutralButton("Restore defaults", null)
            .setPositiveButton("Save to ESP", null)
            .create()
        radioDialog = dialog
        dialog.setOnDismissListener { if (radioDialog === dialog) radioDialog = null }
        dialog.show()
        val save = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
        val defaults = dialog.getButton(AlertDialog.BUTTON_NEUTRAL)
        val cancel = dialog.getButton(AlertDialog.BUTTON_NEGATIVE)
        defaults.setOnClickListener {
            recent.setText(RadioSettings.DEFAULT.recentText())
            inactive.setText(RadioSettings.DEFAULT.inactiveText())
            seconds.setText(RadioSettings.DEFAULT.idleSeconds.toString())
            val defaultPower = RadioSettings.TX_POWER_LEVELS.indexOf(RadioSettings.DEFAULT_POWER_DBM)
            power?.setSelection(defaultPower)
            idlePower?.setSelection(defaultPower)
            status.text = "Defaults selected. Tap Save to ESP to apply."
        }
        save.setOnClickListener {
            val requested = try {
                RadioSettings.fromInput(recent.text.toString(), inactive.text.toString(), seconds.text.toString())
                    .copy(txPowerDbm = power?.let { RadioSettings.TX_POWER_LEVELS[it.selectedItemPosition] },
                        idleTxPowerDbm = idlePower?.let { RadioSettings.TX_POWER_LEVELS[it.selectedItemPosition] })
                    .also { require(it.valid()) { "Inactive power must not exceed recent-activity power." } }
            }
            catch (e: IllegalArgumentException) { status.text = e.message; return@setOnClickListener }
            val client = clients[profile.id]
            if (client == null) { status.text = "Device disconnected. Close this view and reconnect first."; return@setOnClickListener }
            save.isEnabled = false; defaults.isEnabled = false; cancel.isEnabled = false
            recent.isEnabled = false; inactive.isEnabled = false; seconds.isEnabled = false; power?.isEnabled = false; idlePower?.isEnabled = false
            dialog.setCancelable(false)
            status.text = "Saving to ESP…"
            client.updateRadioSettings(requested) { success, message ->
                EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "Radio settings: $message", deviceId = profile.id, deviceName = profile.displayName)
                if (dialog.isShowing) {
                    if (success) {
                        dialog.dismiss()
                        toast(message)
                        onSaved(requested)
                    } else {
                        status.text = message
                        save.isEnabled = true; defaults.isEnabled = true; cancel.isEnabled = true
                        recent.isEnabled = true; inactive.isEnabled = true; seconds.isEnabled = true; power?.isEnabled = true; idlePower?.isEnabled = true
                        dialog.setCancelable(true)
                    }
                }
            }
        }
    }

    private fun showDeviceSettings(profile: BleDeviceProfile, onSaved: () -> Unit = {}) {
        val runtime = runtimes.getValue(profile.id)
        val guest = AccessProtocol.slot(runtime.psk) != 0
        lateinit var settingsDialog: AlertDialog
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(8), dp(24), dp(12))
        }
        var settingsHealthPending = false
        var settingsHealthStarted = false
        var checkRequested = false
        val firmwarePanel = FirmwareUpdatePanel(this, profile, {
            lastDeviceHealth[profile.id]?.takeIf { runtime.ready && android.os.SystemClock.elapsedRealtime() - it.capturedAt <= 60_000 }?.health
        }, { image ->
            if (!appForeground || !authenticated || profiles.firstOrNull { it.id == profile.id } != profile) {
                toast("Reopen this device's settings before updating firmware")
            } else authenticate("Authenticate to update ${profile.displayName}") { ok ->
                if (ok && appForeground && profiles.firstOrNull { it.id == profile.id } == profile) {
                    settingsDialog.dismiss()
                    requestCarOta(profile, image)
                }
            }
        })
        firmwarePanels.add(firmwarePanel)
        val name = EditText(this).apply {
            hint = "Device name"
            setText(profile.displayName)
            setTextColor(colors.text)
            setHintTextColor(colors.muted)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES
        }
        val initialAddress = profile.defaultAddress ?: runtime.cachedAddress
        val configuredAddress = EditText(this).apply {
            hint = "BLE address (optional)"
            setText(initialAddress.orEmpty())
            setTextColor(colors.text)
            setHintTextColor(colors.muted)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS
        }
        val cachedSwitch = Switch(this).apply {
            text = "Use cached device address"
            setTextColor(colors.text)
            isChecked = runtime.preferCached
            isEnabled = runtime.cachedAddress != null || profile.defaultAddress != null
            setPadding(0, dp(6), 0, dp(6))
        }
        val autoConnectSwitch = Switch(this).apply {
            text = "Connect on app open"
            setTextColor(colors.text)
            isChecked = runtime.autoConnect
            setPadding(0, dp(6), 0, dp(6))
        }
        val locationSwitch = Switch(this).apply {
            text = "Log location after a press"
            setTextColor(colors.text)
            isChecked = runtime.recordLocation
            setPadding(0, dp(6), 0, dp(6))
        }
        val address = text("Address: ${runtime.cachedAddress ?: profile.defaultAddress ?: "Not learned yet"}", 12f, false).apply {
            setTextColor(colors.secondary)
            setPadding(0, dp(2), 0, dp(8))
        }
        fun section() = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        layout.addView(sectionLabel("Access and automation"))
        if (store.get(pskJournalKey(profile)) != null) {
            layout.addView(settingRow("Recover interrupted PSK change") {
                recoverPskChange(profile)
            }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        }
        if (guest) {
            layout.addView(text("Press only · Slot " + AccessProtocol.slot(runtime.psk), 15f, true))
        } else if (runtime.psk.isNotEmpty() && !runtime.recoveryRequired) {
            layout.addView(settingRow("Manage access", "Pair a watch or phone, suspend or revoke") {
                settingsDialog.dismiss()
                authenticate("Authenticate to manage device access") { ok ->
                    if (ok && appForeground && authenticated && profile in profiles && !hasPendingOperations) {
                        WidgetPressService.releaseIdleConnection(profile.id)
                        if (clients[profile.id]?.isRunning != true) ensureClient(profile)
                        accessPanel.manage(profile) { change, reply ->
                            val client = clients[profile.id]
                            if (!appForeground || !authenticated || profile !in profiles || hasPendingOperations) {
                                reply(null, "Finish the current operation and reopen Manage access.")
                                true
                            } else if (client?.readyForRequest != true) {
                                false
                            } else {
                                client.manage(change, reply)
                                true
                            }
                        }
                    }
                }
            }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        }
        if (profile.type == BleDeviceType.CAR) {
            layout.addView(settingRow("Connect when car radio disconnects", radioHint(profile)) {
                settingsDialog.dismiss()
                openRadioSetup(profile)
            }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        }
        if (!guest) {
            layout.addView(settingRow("Device health", "Signal, firmware and radio settings") {
                settingsDialog.dismiss()
                showDeviceHealth(profile)
            }, LinearLayout.LayoutParams(-1, -2))
        }
        layout.addView(sectionLabel("Preferences"), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(10) })
        layout.addView(autoConnectSwitch, LinearLayout.LayoutParams(-1, -2))
        layout.addView(locationSwitch, LinearLayout.LayoutParams(-1, -2))
        layout.addView(sectionLabel("Device settings"), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) })
        val connection = section()
        connection.addView(sectionLabel("Device name"))
        connection.addView(name)
        connection.addView(sectionLabel("Bluetooth address"))
        connection.addView(configuredAddress)
        connection.addView(cachedSwitch, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(4) })
        connection.addView(address, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        connection.addView(text("Save changes before reconnecting or scanning.", 12f, false),
            LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        connection.addView(settingRow("Reconnect") {
            if (restartDeviceConnection(profile, false)) settingsDialog.dismiss()
        }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        connection.addView(settingRow("Rescan for this device") {
            if (restartDeviceConnection(profile, true)) settingsDialog.dismiss()
        }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        val expandConnection = layout.settingsGroup("Name and Bluetooth", initialAddress ?: "Learn the address on connection", connection)
        val keys = section()
        val pskActionLabel = when {
            guest -> "Replace key on this phone"
            runtime.psk.isEmpty() -> "Set PSK on app"
            profile.supportsRemotePskUpdate -> "Change PSK on ESP and app"
            else -> "Change PSK saved on app"
        }
        keys.addView(settingRow(pskActionLabel) {
            showPskEditor(profile, recovery = false, onSaved)
        }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        if (!guest && runtime.psk.isNotEmpty() && profile.supportsRemotePskUpdate) {
            keys.addView(settingRow("Change PSK saved on app") {
                authenticate("Authenticate for PSK recovery") { ok ->
                    if (ok) showPskEditor(profile, recovery = true, onSaved)
                }
            }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
            keys.addView(text(
                "Use the phone-only option to recover an existing key.",
                12f,
                false,
            ).apply { setTextColor(colors.secondary) }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) })
        } else if (!guest && !profile.supportsRemotePskUpdate) {
            keys.addView(text(
                "PSK changes here affect only this app. Update the matching ESPHome secret and firmware separately.",
                12f,
                false,
            ).apply { setTextColor(colors.secondary) }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) })
        }
        if (runtime.psk.isEmpty()) layout.addView(keys)
        else layout.settingsGroup(if (guest) "Watch or phone key" else "Owner key", "Change or recover a saved key", keys)
        if (!guest) {
            val firmware = section()
            firmwarePanel.visibility = View.GONE
            val checkFirmware = settingRow("Check for firmware updates") {}
            checkFirmware.setOnClickListener {
                if (!checkRequested) {
                    checkRequested = true
                    checkFirmware.visibility = View.GONE
                    firmwarePanel.visibility = View.VISIBLE
                    firmwarePanel.start()
                    firmwareHealthFetch?.invoke()
                }
            }
            firmware.addView(checkFirmware, LinearLayout.LayoutParams(-1, -2))
            firmware.addView(firmwarePanel, LinearLayout.LayoutParams(-1, -2))
            if (profile.supportsBleOta) {
                firmware.addView(settingRow("Update ESP firmware (.bin)") {
                    pendingFirmwareProfileId = profile.id
                    firmwarePickerActive = true
                    // Close settings before handing off to the file picker.
                    settingsDialog.dismiss()
                    firmwareFileLauncher.launch(arrayOf("application/octet-stream", "*/*"))
                }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(4) })
            }
            layout.settingsGroup("Firmware updates", if (profile.supportsBleOta) "Check for updates or install a file" else "View ESPHome updates", firmware)
        }
        layout.addView(settingRow("Remove device") {
            AppAppearance.dialog(this)
                .setTitle("Remove ${profile.displayName}?")
                .setMessage("This removes its card, saved PSK, address, and per-device settings from this phone. It does not change the ESP.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Remove") { _, _ -> removeDevice(profile) }
                .show()
        }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(20) })
        val scroll = ScrollView(this).apply {
            isFillViewport = true
            addView(layout, FrameLayout.LayoutParams(-1, -2))
        }

        AppAppearance.dialog(this)
            .setTitle("${profile.displayName} Settings")
            .setView(scroll)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Save", null)
            .create().also { dialog ->
                settingsDialog = dialog
                dialog.setOnDismissListener {
                    firmwarePanel.close(); firmwarePanels.remove(firmwarePanel)
                    firmwareHealthFetch = null
                    if (settingsHealthPending) clients[profile.id]?.cancelDeviceHealth()
                }
                dialog.setOnShowListener {
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                        val newName = name.text.toString().trim()
                        val newAddress = configuredAddress.text.toString().trim().uppercase().ifEmpty { null }
                        val issue = when {
                            newName.isEmpty() -> name to "Name is required"
                            newAddress == null && profiles.any { it.id != profile.id && it.type == profile.type } ->
                                configuredAddress to "An address is required for multiple devices of the same type"
                            newAddress != null && !android.bluetooth.BluetoothAdapter.checkBluetoothAddress(newAddress) ->
                                configuredAddress to "Use AA:BB:CC:DD:EE:FF"
                            newAddress != null && profiles.any { it.id != profile.id && (it.defaultAddress ?: runtimes[it.id]?.cachedAddress) == newAddress } ->
                                configuredAddress to "That address is already configured"
                            else -> null
                        }
                        if (issue != null) {
                            expandConnection()
                            issue.first.error = issue.second
                            issue.first.requestFocus()
                            return@setOnClickListener
                        }
                        if (newName == profile.displayName && newAddress == initialAddress &&
                            runtime.preferCached == cachedSwitch.isChecked && runtime.autoConnect == autoConnectSwitch.isChecked &&
                            runtime.recordLocation == locationSwitch.isChecked) {
                            dialog.dismiss()
                            return@setOnClickListener
                        }
                        val connectionChanged = initialAddress != newAddress || runtime.preferCached != cachedSwitch.isChecked
                        val startAutomatic = !runtime.autoConnect && autoConnectSwitch.isChecked
                        runtime.preferCached = cachedSwitch.isChecked
                        store.put(profile.preferCachedStoreKey, runtime.preferCached.toString())
                        runtime.autoConnect = autoConnectSwitch.isChecked
                        store.put(profile.autoConnectStoreKey, runtime.autoConnect.toString())
                        val requestLocationPermission = locationSwitch.isChecked && !hasLocationPermission()
                        runtime.recordLocation = locationSwitch.isChecked && !requestLocationPermission
                        store.put(profile.recordLocationStoreKey, runtime.recordLocation.toString())
                        if (requestLocationPermission) pendingLocationDeviceId = profile.id
                        dialog.dismiss()
                        // Displaying a learned address does not pin it on an unchanged save.
                        val target = if (newAddress == initialAddress) profile.defaultAddress else newAddress
                        val updated = profile.copy(displayName = newName, defaultAddress = target)
                        if (updated != profile || connectionChanged) updateProfile(profile, updated, connectionChanged)
                        if (runtime.autoConnect && (connectionChanged || startAutomatic)) ensureClient(updated)
                        updateDeviceView(profile.id)
                        if (requestLocationPermission) {
                            locationPermissionLauncher.launch(
                                arrayOf(
                                    Manifest.permission.ACCESS_FINE_LOCATION,
                                    Manifest.permission.ACCESS_COARSE_LOCATION,
                                ),
                            )
                        }
                        onSaved()
                    }
                }
                dialog.show()
                if (guest) return@also
                firmwareHealthFetch = {
                    if (checkRequested && dialog.isShowing && appForeground && runtime.ready && !hasPendingOperations && !settingsHealthStarted) {
                        settingsHealthStarted = true; settingsHealthPending = true
                        clients[profile.id]?.requestDeviceHealth { snapshot, _ ->
                            settingsHealthPending = false
                            if (dialog.isShowing && snapshot != null) {
                                lastDeviceHealth[profile.id] = TimedDeviceHealth(snapshot, android.os.SystemClock.elapsedRealtime())
                                firmwarePanel.refreshInstalled()
                            }
                        }
                    }
                }
            }
    }

    private fun showPskEditor(profile: BleDeviceProfile, recovery: Boolean, onSaved: () -> Unit = {}) {
        val runtime = runtimes.getValue(profile.id)
        val appOnly = !profile.supportsRemotePskUpdate || AccessProtocol.slot(runtime.psk) != 0
        lateinit var setupDialog: AlertDialog
        val initialSetup = runtime.psk.isEmpty()
        val createsDeviceKey = !appOnly && !recovery && !initialSetup
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(8), dp(24), dp(12))
        }
        val current = if (!appOnly && !recovery && runtime.psk.isNotEmpty()) pskInput("Existing PSK") else null
        val next = pskInput(if (initialSetup) "PSK" else "New PSK")
        val confirm = if (initialSetup) null else pskInput("Confirm new PSK")
        layout.addView(text(when {
            appOnly -> "This changes only the encrypted key saved on this phone."
            recovery -> "This replaces only the encrypted PSK saved on this app. Use it when the ESP was changed elsewhere or the old PSK is unavailable."
            runtime.psk.isEmpty() -> "Enter the PSK already installed on this device."
            profile.supportsRemotePskUpdate -> "The existing PSK is verified locally, then the authenticated car and this phone are updated together."
            else -> "First update ESPHome, then enter the existing and new PSKs here to update this phone's matching copy."
        }, 13f, false).apply { setTextColor(colors.secondary) }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) })
        if (createsDeviceKey) layout.addView(text(PskKeyPolicy.NEW_KEY_GUIDANCE, 13f, false),
            LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) })
        current?.let { layout.addView(it, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) }) }
        layout.addView(next, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        confirm?.let { layout.addView(it, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) }) }
        if (initialSetup) layout.addView(primaryButton("Join with QR or text") {
            accessPanel.join(profile) { key ->
                if (appForeground && authenticated && profile in profiles && runtime.psk.isEmpty()) {
                    savePsk(profile, key)
                    setupDialog.dismiss()
                    onSaved()
                    toast("Press-only access saved")
                }
            }
        }, LinearLayout.LayoutParams(-1, -2))
        if (!initialSetup) layout.addView(primaryButton("Generate secure 32-character PSK") {
            val generated = DevicePskGenerator.generate()
            next.setText(generated)
            confirm?.setText(generated)
            showGeneratedPsk(generated)
        }, LinearLayout.LayoutParams(-1, -2))

        AppAppearance.dialog(this)
            .setTitle(when {
                appOnly -> "PSK saved on app"
                recovery -> "PSK saved on app"
                else -> "${profile.displayName} PSK"
            })
            .setView(layout)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Save", null)
            .create().also { dialog ->
                setupDialog = dialog
                dialog.setOnShowListener {
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                        val value = next.text.toString().trim()
                        when {
                            current != null && current.text.toString().trim() != runtime.psk -> current.error = "Existing PSK is incorrect"
                            !PskUpdateProtocol.validKey(value) -> next.error = "Use 1–128 UTF-8 bytes without NUL characters"
                            createsDeviceKey && !PskUpdateProtocol.validNewKey(value) -> next.error = PskKeyPolicy.NEW_KEY_GUIDANCE
                            confirm != null && value != confirm.text.toString().trim() -> confirm.error = "PSKs do not match"
                            else -> {
                                dialog.dismiss()
                                if (createsDeviceKey) {
                                    requestCarPskUpdate(profile, value, onSaved)
                                } else {
                                    savePsk(profile, value)
                                    toast("Saved PSK updated on this phone")
                                    onSaved()
                                }
                            }
                        }
                    }
                }
                dialog.show()
            }
    }

    private fun showAddDevice() {
        if (!authenticated || hasPendingOperations) {
            toast("Finish the current action before adding a device")
            return
        }
        authenticate("Authenticate to add a BLE device") { ok ->
            if (!ok) return@authenticate
            val labels = arrayOf("ESPHome device", "Standalone device")
            AppAppearance.dialog(this)
                .setTitle("Add device")
                .setItems(labels) { _, which ->
                    showAddDeviceDetails(if (which == 0) BleDeviceType.ESPHOME_ACCESS else BleDeviceType.CAR)
                }
                .show()
        }
    }

    private fun showAddDeviceDetails(type: BleDeviceType) {
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(8), dp(24), dp(12))
        }
        val name = EditText(this).apply {
            hint = "Name"
            setText(if (type == BleDeviceType.CAR) "Car" else "Access Device")
            setTextColor(colors.text)
            setHintTextColor(colors.muted)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES
        }
        val address = EditText(this).apply {
            hint = "BLE address (optional)"
            setTextColor(colors.text)
            setHintTextColor(colors.muted)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS
        }
        layout.addView(text(
            "The name is your own label and does not need to match the ESP's Bluetooth name. The BLE address uniquely identifies the physical ESP. It is optional for the first device of this type, but required when two devices use the same firmware profile.",
            13f,
            false,
        ).apply { setTextColor(colors.secondary) }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) })
        layout.addView(name, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        layout.addView(address)

        AppAppearance.dialog(this)
            .setTitle(if (type == BleDeviceType.CAR) "Add standalone device" else "Add ESPHome device")
            .setView(layout)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Add", null)
            .create().also { dialog ->
                dialog.setOnShowListener {
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                        val deviceName = name.text.toString().trim()
                        val targetAddress = address.text.toString().trim().uppercase().ifEmpty { null }
                        when {
                            deviceName.isEmpty() -> name.error = "Name is required"
                            targetAddress == null && profiles.any { it.type == type } -> address.error = "Address is required for another device of this type"
                            profiles.filter { it.type == type }.any {
                                it.defaultAddress == null && runtimes[it.id]?.cachedAddress == null
                            } -> address.error = "Connect the existing device once so its address can be learned"
                            targetAddress != null && !targetAddress.matches(Regex("[0-9A-F]{2}(:[0-9A-F]{2}){5}")) -> address.error = "Use AA:BB:CC:DD:EE:FF"
                            targetAddress != null && profiles.any { (it.defaultAddress ?: runtimes[it.id]?.cachedAddress) == targetAddress } -> address.error = "That address is already configured"
                            else -> {
                                // Once two cards share one firmware/service UUID,
                                // pin every card of that type to a learned address.
                                profiles.filter { it.type == type }.forEach { existing ->
                                    val learned = existing.defaultAddress ?: runtimes[existing.id]?.cachedAddress
                                    if (learned != null) {
                                        val existingIndex = profiles.indexOfFirst { it.id == existing.id }
                                        profiles[existingIndex] = existing.copy(defaultAddress = learned)
                                        runtimes.getValue(existing.id).preferCached = true
                                        store.put(existing.preferCachedStoreKey, "true")
                                    }
                                }
                                val profile = BleDeviceProfiles.create(type, displayName = deviceName, targetAddress = targetAddress)
                                profiles.add(profile)
                                runtimes[profile.id] = DeviceRuntime(
                                    cachedAddress = targetAddress,
                                    preferCached = targetAddress != null,
                                    message = "PSK required",
                                )
                                profileRepository.save(profiles)
                                dialog.dismiss()
                                rebuildUi()
                                showPskEditor(profile, recovery = false)
                            }
                        }
                    }
                }
                dialog.show()
            }
    }

    private fun updateProfile(profile: BleDeviceProfile, updated: BleDeviceProfile, connectionChanged: Boolean) {
        val index = profiles.indexOf(profile)
        if (index < 0) return
        if (connectionChanged) {
            WidgetPressService.releaseIdleConnection(profile.id)
            stopClient(profile.id)
            lastDeviceHealth.remove(profile.id)
            val runtime = runtimes.getValue(profile.id)
            if (updated.defaultAddress != null) {
                runtime.cachedAddress = updated.defaultAddress
                store.put(profile.addressStoreKey, updated.defaultAddress)
            } else if (profile.defaultAddress != null || !runtime.preferCached) {
                runtime.cachedAddress = null
                store.remove(profile.addressStoreKey)
            }
        }
        profiles[index] = updated
        profileRepository.save(profiles)
        PressWidgetProvider.refreshAll(this)
        setContentView(buildUi())
        showLock(!authenticated)
        updateAllDeviceViews()
    }

    private fun removeDevice(profile: BleDeviceProfile) {
        WidgetPressService.releaseIdleConnection(profile.id)
        val radioSettings = RadioPreparationSettings(store)
        radioSettings.config()?.takeIf { it.profileId == profile.id }?.let { config ->
            radioSettings.clear()
            RadioPreparationMonitoring.stopAssociation(this, config)
        }
        stopClient(profile.id)
        profiles.removeAll { it.id == profile.id }
        SharedPressQueue.forget(profile.id)
        runtimes.remove(profile.id)
        lastDeviceHealth.remove(profile.id)
        listOf(
            profile.pskStoreKey,
            profile.addressStoreKey,
            profile.preferCachedStoreKey,
            profile.autoConnectStoreKey,
            profile.recordLocationStoreKey,
            pskJournalKey(profile),
        ).forEach(store::remove)
        profileRepository.save(profiles)
        rebuildUi()
    }

    private fun rebuildUi() {
        PressWidgetProvider.refreshAll(this)
        stopAllClients()
        setContentView(buildUi())
        showLock(!authenticated)
        if (authenticated) startForegroundClients()
    }

    private fun showAppSettings() {
        if (hasPendingOperations) {
            toast(if (pendingOtaImage != null) "Finish the firmware update before changing settings" else "Finish the current BLE action first")
            return
        }
        val options = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), 0)
        }
        val authSwitch = Switch(this).apply {
            text = "Require device authentication"
            setTextColor(colors.text)
            isChecked = requireAuthentication
            setPadding(0, dp(8), 0, dp(8))
        }
        var selectedDuration = BackgroundConnectionDuration.fromSaved(store.get(BackgroundConnectionDuration.STORE_KEY))
        var selectedPressTimeout = PressConnectionTimeout.milliseconds(store.get(PressConnectionTimeout.STORE_KEY)) / 1_000
        lateinit var settingsDialog: AlertDialog
        val persistSettings = {
            requireAuthentication = authSwitch.isChecked
            store.put("require_auth", requireAuthentication.toString())
            store.put(BackgroundConnectionDuration.STORE_KEY, selectedDuration.name)
            store.put(PressConnectionTimeout.STORE_KEY, selectedPressTimeout.toString())
        }
        options.addView(sectionLabel("Security"))
        options.addView(authSwitch)
        options.addView(sectionLabel("Appearance"), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(12) })
        options.addView(settingRow("Theme and accent colour") {
            persistSettings()
            settingsDialog.dismiss()
            showAppearanceSettings()
        }, LinearLayout.LayoutParams(-1, -2))
        options.addView(sectionLabel("Connection"), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(12) })
        options.addView(settingRow("Connect when car radio disconnects", radioHint()) {
            persistSettings()
            settingsDialog.dismiss()
            openRadioSetup()
        }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        lateinit var durationButton: Button
        durationButton = settingRow("Background connections: ${selectedDuration.label}") {
            val choices = BackgroundConnectionDuration.entries
            AppAppearance.dialog(this)
                .setTitle("Background connection duration")
                .setSingleChoiceItems((choices.map { it.label } + "Custom…").toTypedArray(),
                    choices.indexOf(selectedDuration).let { if (it < 0) choices.size else it }) { dialog, index ->
                    dialog.dismiss()
                    if (index < choices.size) {
                        selectedDuration = choices[index]
                        durationButton.text = "Background connections: ${selectedDuration.label}"
                    } else showDurationEditor("Background connection duration", (selectedDuration.milliseconds / 1_000).coerceAtLeast(1)) {
                        selectedDuration = BackgroundConnectionDuration.custom(it)
                        durationButton.text = "Background connections: ${selectedDuration.label}"
                    }
                }
                .setNegativeButton("Cancel", null)
                .show()
        }
        options.addView(durationButton, LinearLayout.LayoutParams(-1, -2))
        options.addView(text("Keeps Bluetooth connected after leaving the app, a widget press or a radio disconnect.", 12f, false),
            LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(6) })
        lateinit var pressTimeoutButton: Button
        pressTimeoutButton = settingRow("Queued press timeout: ${DurationInput.label(selectedPressTimeout)}") {
            showDurationEditor("Queued press connection timeout", selectedPressTimeout, 10) {
                selectedPressTimeout = it
                pressTimeoutButton.text = "Queued press timeout: ${DurationInput.label(it)}"
            }
        }
        options.addView(pressTimeoutButton, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) })
        options.addView(text("Cancels a queued press if the device takes too long to connect.", 12f, false),
            LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(6) })
        options.addView(sectionLabel("Devices"), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(12) })
        options.addView(settingRow("Add device") {
            persistSettings()
            settingsDialog.dismiss()
            showAddDevice()
        }, LinearLayout.LayoutParams(-1, -2))
        options.addView(sectionLabel("Privacy and support"), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(12) })
        options.addView(settingRow("Connection notifications") { showConnectionNotifications() }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        options.addView(settingRow("Privacy policy") { showPrivacyPolicy() }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        options.addView(settingRow("Contact support") {
            runCatching {
                startActivity(Intent(Intent.ACTION_SENDTO, "mailto:info@6675162.xyz".toUri())
                    .putExtra(Intent.EXTRA_SUBJECT, "Remote Key support"))
            }.onFailure { toast("Email info@6675162.xyz for support") }
        }, LinearLayout.LayoutParams(-1, -2))
        options.addView(settingRow("Copy support summary") { copySupportSummary() },
            LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) })
        options.addView(text("Includes versions and signal readings. Excludes keys, addresses and logs.", 12f, false),
            LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(6) })
        options.addView(sectionLabel("About"), LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(16) })
        options.addView(settingRow("Setup and project info") { showProjectInfo() },
            LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        options.addView(text("App version: ${BuildConfig.VERSION_NAME} (build ${BuildConfig.VERSION_CODE})", 14f, false).apply {
            setTextIsSelectable(true)
            setTextColor(colors.secondary)
            setPadding(0, dp(4), 0, dp(16))
        }, LinearLayout.LayoutParams(-1, -2))
        settingsDialog = AppAppearance.dialog(this)
            .setTitle("Remote Key Settings")
            .setView(ScrollView(this).apply { addView(options) })
            .setPositiveButton("Done") { _, _ ->
                persistSettings()
            }
            .create()
        settingsDialog.show()
    }

    private fun showDurationEditor(title: String, seconds: Long, defaultSeconds: Long? = null, onSaved: (Long) -> Unit) {
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(8), dp(24), dp(12))
        }
        val minutes = seconds % 60 == 0L
        val amount = EditText(this).apply {
            hint = "Duration"; contentDescription = "Duration amount"
            inputType = InputType.TYPE_CLASS_NUMBER
            setText((if (minutes) seconds / 60 else seconds).toString())
            setTextColor(colors.text); setHintTextColor(colors.muted)
        }
        val units = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, arrayOf("Seconds", "Minutes"))
            contentDescription = "Duration unit"
            setSelection(if (minutes) 1 else 0)
        }
        layout.addView(amount); layout.addView(units)
        layout.addView(text("Enter a whole number from 1 second to 24 hours.", 13f, false))
        val builder = AppAppearance.dialog(this).setTitle(title).setView(layout)
            .setNegativeButton("Cancel", null).setPositiveButton("Use duration", null)
        if (defaultSeconds != null) builder.setNeutralButton("Default (${DurationInput.label(defaultSeconds)})") { _, _ -> onSaved(defaultSeconds) }
        val dialog = builder.create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val selected = DurationInput.seconds(amount.text.toString(), units.selectedItemPosition == 1)
                if (selected == null) amount.error = "Use 1–86400 seconds or 1–1440 minutes"
                else { onSaved(selected); dialog.dismiss() }
            }
        }
        dialog.show()
    }

    private fun showAppearanceSettings() {
        val initial = AppAppearance.read(this)
        val picker = AppearanceSettingsView(this, initial)
        AppAppearance.dialog(this).setTitle("Appearance")
            .setView(ScrollView(this).apply { addView(picker) })
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Apply") { _, _ ->
                if (picker.selection != initial) {
                    AppAppearance.save(this, picker.selection)
                    recreate()
                }
            }.show()
    }

    private fun showProjectInfo(firstLaunch: Boolean = false) {
        if (isFinishing || isDestroyed) return
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), dp(16))
        }
        fun LinearLayout.paragraph(message: String) {
            addView(text(message, 15f, false).apply {
                setPadding(0, 0, 0, dp(12))
                setTextIsSelectable(true)
            })
        }
        fun LinearLayout.link(label: String, url: String) {
            addView(settingRow(label) {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, url.toUri()))
                } catch (_: android.content.ActivityNotFoundException) {
                    AppAppearance.dialog(context)
                        .setTitle("Copy this link to a browser")
                        .setView(text(url, 15f, false).apply {
                            setTextIsSelectable(true)
                            setPadding(dp(20), dp(12), dp(20), dp(12))
                        })
                        .setPositiveButton("Done", null).show()
                }
            }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) })
        }
        val docs = "${FirmwareUpdates.REPO}/blob/main"
        content.apply {
            paragraph("Remote Key is a DIY project. Your phone talks over Bluetooth to an ESP controller that operates your remote or gate. You need the hardware and matching firmware.")
            addView(sectionLabel("1  Prepare your ESP"))
            paragraph("Building your own? Tap a device below for setup steps. If an owner invited you, skip to step 2.")
            settingsGroup("Standalone · car remote", "ESP32-C3 and a physical remote",
                LinearLayout(context).apply {
                    orientation = LinearLayout.VERTICAL
                    paragraph("Check the remote’s voltage and button circuit against the wiring guide before connecting it. Keep the output disconnected for the first test.")
                    paragraph("For a blank ESP32-C3, build the car firmware with PlatformIO. Create a private owner key (PSK), provision it with the project helper and flash the full build over USB. The wireless update file alone cannot initialise a blank board.")
                    paragraph("Already set up? Keep the existing key and do not erase the board.")
                    link("Car wiring and parts", "${FirmwareUpdates.REPO}#car-hardware")
                    link("USB installation and owner key", "$docs/ESP32-C3_Firmware/OTA_BOOTSTRAP.md")
                })
            settingsGroup("ESPHome · gate", "ESPHome project and gate controller",
                LinearLayout(context).apply {
                    orientation = LinearLayout.VERTICAL
                    paragraph("Copy the full gate project, including its headers and components. Match the board, pins and network settings to your installation.")
                    paragraph("Set a unique ble_psk in your private secrets.yaml. Validate, compile and install the project with ESPHome. Check the startup logs before connecting the gate output.")
                    link("ESPHome installation", "$docs/ESPHome_Gate_Firmware/README.md")
                })
            addView(sectionLabel("2  Pair your phone").apply { setPadding(0, dp(16), 0, dp(8)) })
            paragraph("Choose the matching device type and allow Bluetooth access. In the device’s settings, tap Set PSK on app. Enter the same private key you installed on the ESP, or use Join with QR or text for an invitation.")
            addView(sectionLabel("3  Check the connection"))
            paragraph("Power the ESP and stay nearby. Look for Connected or a live gate position. Saving the key does not press the remote. If the device stays offline, check Bluetooth, firmware and the key.")
            link("Open setup guide on GitHub", "$docs/UPGRADE_V3.md")
            addView(sectionLabel("Get help with your setup"))
            paragraph("Give an AI assistant the public guide, your board model and your goal. Ask for a checklist and check it against the guide before making changes.")
            paragraph("Keep keys, pairing codes, passwords and private configuration files out of chats and public posts.")
            addView(sectionLabel("Contribute"))
            paragraph("We welcome pull requests for features, fixes and documentation. We’ll consider each one. Please describe your changes and how you tested them.")
            link("Open project on GitHub", FirmwareUpdates.REPO)
        }
        val builder = AppAppearance.dialog(this)
            .setTitle(if (firstLaunch) "Get started with Remote Key" else "Setup and project info")
            .setView(ScrollView(this).apply { addView(content) })
        if (firstLaunch) {
            val welcome = builder.setCancelable(false)
                .setNegativeButton("Later") { _, _ -> completeInitialSetup(emptyList()) }
                .setPositiveButton("Choose devices") { _, _ -> showInitialSetup() }
                .create()
            welcomeDialog = welcome
            welcome.setOnDismissListener { welcomeDialog = null }
            welcome.show()
        } else {
            builder.setPositiveButton("Done", null).show()
        }
    }

    private fun showPrivacyPolicy() {
        val policy = resources.openRawResource(R.raw.privacy_policy).bufferedReader().use { it.readText() }
        val content = text("", 15f, false).apply {
            text = HtmlCompat.fromHtml(policy, HtmlCompat.FROM_HTML_MODE_LEGACY)
            setTextIsSelectable(true)
            movementMethod = LinkMovementMethod.getInstance()
            setLinkTextColor(colors.accent)
            setPadding(dp(20), dp(12), dp(20), dp(12))
        }
        AppAppearance.dialog(this)
            .setTitle("Privacy policy")
            .setView(ScrollView(this).apply { addView(content) })
            .setPositiveButton("Done", null)
            .show()
    }

    private fun showConnectionNotifications() {
        AppAppearance.dialog(this)
            .setTitle("Connection notifications")
            .setMessage("Remote Key can keep Bluetooth connections ready after you leave the app for the duration chosen in App Settings, or while an operation finishes. Allow notifications to see when this is happening. Notifications are optional and never contain ads.")
            .setPositiveButton("Enable / manage") { _, _ ->
                if (Build.VERSION.SDK_INT >= 33 &&
                    ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
                    (store.get("notification_permission_requested") != "true" || shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS))) {
                    store.put("notification_permission_requested", "true")
                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                } else {
                    val intent = if (Build.VERSION.SDK_INT >= 26) {
                        Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                    } else {
                        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, "package:$packageName".toUri())
                    }
                    runCatching { startActivity(intent) }.onFailure { toast("Open Android Settings to manage Remote Key notifications") }
                }
            }
            .setNegativeButton("Not now", null)
            .show()
    }

    private fun copySupportSummary() {
        val bluetooth = BluetoothAvailability.read(this, bluetoothManager)
        val summary = SupportSummary.format(BuildConfig.VERSION_NAME, BuildConfig.VERSION_CODE, Build.VERSION.SDK_INT,
            bluetooth.message ?: "On", BackgroundConnectionDuration.fromSaved(store.get(BackgroundConnectionDuration.STORE_KEY)),
            profiles.map { profile ->
                val runtime = runtimes.getValue(profile.id)
                SupportDeviceInfo(if (profile.type == BleDeviceType.CAR) "Standalone" else "ESPHome",
                    runtime.state.name, runtime.ready, runtime.autoConnect, lastDeviceHealth[profile.id])
            }, android.os.SystemClock.elapsedRealtime(), PressConnectionTimeout.milliseconds(store.get(PressConnectionTimeout.STORE_KEY)))
        getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Remote Key support summary", summary))
        toast("Support summary copied")
    }

    private fun showGeneratedPsk(generated: String) {
        val value = text(generated, 17f, true).apply {
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            setPadding(dp(16), dp(18), dp(16), dp(18))
        }
        AppAppearance.dialog(this)
            .setTitle("Save this PSK now")
            .setMessage("This is the only time Remote Key will display or offer to copy this generated PSK. It remains masked after this dialog closes. Return to the PSK dialog and tap Save to apply it.")
            .setView(value)
            .setNegativeButton("Done", null)
            .setPositiveButton("Copy PSK") { _, _ ->
                val clip = ClipData.newPlainText("Remote Key PSK", generated)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    clip.description.extras = PersistableBundle().apply {
                        putBoolean("android.content.extra.IS_SENSITIVE", true)
                    }
                }
                getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
                Toast.makeText(this, "PSK copied. Store it securely, then save the PSK dialog.", Toast.LENGTH_LONG).show()
            }
            .show()
    }

    private fun savePsk(profile: BleDeviceProfile, value: String, restartClient: Boolean = true) {
        WidgetPressService.releaseIdleConnection(profile.id)
        store.putDurable(profile.pskStoreKey, value)
        runtimes.getValue(profile.id).psk = value
        if (restartClient) {
            stopClient(profile.id)
            if (appForeground && authenticated && runtimes.getValue(profile.id).autoConnect) mainHandler.post { ensureClient(profile) }
        }
    }

    private fun pskJournalKey(profile: BleDeviceProfile) = "${profile.pskStoreKey}_pending_change"

    private fun recoverPskChange(profile: BleDeviceProfile) {
        if (!requireBluetoothAvailable()) return
        authenticate("Authenticate to recover the device key") { ok ->
            if (!ok) return@authenticate
            val journal = runCatching { org.json.JSONObject(store.get(pskJournalKey(profile)) ?: return@authenticate) }.getOrNull()
            if (journal == null) { toast("Recovery record is unavailable"); return@authenticate }
            val candidates = listOf(journal.getString("candidate"), journal.getString("old")).distinct()
            fun attempt(index: Int) {
                if (!appForeground || index >= candidates.size) {
                    toast("Could not verify a key. Both keys remain saved; move closer and retry."); return
                }
                stopClient(profile.id)
                val runtime = runtimes.getValue(profile.id)
                val generation = (clientGenerations[profile.id] ?: 0) + 1
                clientGenerations[profile.id] = generation
                val client = BleCarKeyClient(this, bluetoothManager, profile, listenerFor(profile, generation)) { verified ->
                    if (verified) {
                        try {
                            savePsk(profile, candidates[index], restartClient = false)
                            store.removeDurable(pskJournalKey(profile))
                            runtime.recoveryRequired = false
                            stopClient(profile.id)
                            toast("Installed key verified and saved. Recovery complete.")
                            ensureClient(profile)
                        } catch (_: Exception) { toast("Could not save confirmed key. Recovery keys retained.") }
                    } else attempt(index + 1)
                }
                clients[profile.id] = client
                client.start(candidates[index], runtime.cachedAddress ?: profile.defaultAddress, true)
                toast("Checking the installed key without pressing the remote…")
            }
            attempt(0)
        }
    }

    private fun authenticate(reason: String, result: (Boolean) -> Unit) {
        val allowed = if (Build.VERSION.SDK_INT >= 30) BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL else BiometricManager.Authenticators.BIOMETRIC_STRONG
        val keyguard = getSystemService(KeyguardManager::class.java)
        val route = AppPolicies.authenticationRoute(Build.VERSION.SDK_INT,
            BiometricManager.from(this).canAuthenticate(allowed) == BiometricManager.BIOMETRIC_SUCCESS, keyguard.isDeviceSecure)
        if (route == AppPolicies.AuthenticationRoute.CREDENTIAL) return authenticateCredential(reason, result)
        if (route == AppPolicies.AuthenticationRoute.UNAVAILABLE) {
            toast("Set a device PIN, password, or biometric before using protected actions")
            return result(false)
        }
        BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) = result(true)
                override fun onAuthenticationError(code: Int, message: CharSequence) {
                    if (code == BiometricPrompt.ERROR_NEGATIVE_BUTTON && Build.VERSION.SDK_INT < 30 && keyguard.isDeviceSecure)
                        authenticateCredential(reason, result)
                    else result(false)
                }
            },
        ).authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle("Remote Key")
                .setSubtitle(reason)
                .setAllowedAuthenticators(allowed)
                .apply { if (Build.VERSION.SDK_INT < 30) setNegativeButtonText(if (keyguard.isDeviceSecure) "Use device PIN" else "Cancel") }
                .build(),
        )
    }

    @Suppress("DEPRECATION")
    private fun authenticateCredential(reason: String, result: (Boolean) -> Unit) {
        val keyguard = getSystemService(KeyguardManager::class.java)
        val intent = if (keyguard.isDeviceSecure) keyguard.createConfirmDeviceCredentialIntent("Remote Key", reason) else null
        if (intent == null || credentialCallback != null) return result(false)
        credentialCallback = result
        try { credentialLauncher.launch(intent) }
        catch (_: Exception) { credentialCallback = null; result(false) }
    }

    private fun requiredPermissions(): Array<String> = if (Build.VERSION.SDK_INT >= 31) {
        arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
    } else {
        arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
    }

    private fun hasPermissions() = requiredPermissions().all {
        ContextCompat.checkSelfPermission(this, it) == PackageManager.PERMISSION_GRANTED
    }

    private fun hasLocationPermission() =
        ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED ||
            ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED

    @android.annotation.SuppressLint("MissingPermission")
    private fun captureOperationLocation(profile: BleDeviceProfile, locationSession: String) {
        if (!runtimes.getValue(profile.id).recordLocation || !hasLocationPermission()) return
        val operationTime = System.currentTimeMillis()
        try {
            val manager = getSystemService(LocationManager::class.java)
            val provider = when {
                manager.isProviderEnabled(LocationManager.GPS_PROVIDER) -> LocationManager.GPS_PROVIDER
                manager.isProviderEnabled(LocationManager.NETWORK_PROVIDER) -> LocationManager.NETWORK_PROVIDER
                else -> {
                    EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "Location not recorded: location services are disabled", deviceId = profile.id, deviceName = profile.displayName)
                    return
                }
            }
            val save: (Location?) -> Unit = { location ->
                if (location == null) {
                    EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "Location not recorded: no current fix available", deviceId = profile.id, deviceName = profile.displayName)
                } else {
                    EventLog.addLocation(this, location.latitude, location.longitude, location.accuracy, locationSession, operationTime, profile.id, profile.displayName)
                    EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "Saved operation location with +/-${location.accuracy.toInt()} m accuracy", deviceId = profile.id, deviceName = profile.displayName)
                }
            }
            if (Build.VERSION.SDK_INT >= 30) {
                manager.getCurrentLocation(provider, CancellationSignal(), mainExecutor, save)
            } else {
                val listener = object : LocationListener {
                    override fun onLocationChanged(location: Location) {
                        manager.removeUpdates(this)
                        save(location)
                    }
                    override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) = Unit
                    override fun onProviderEnabled(provider: String) = Unit
                    override fun onProviderDisabled(provider: String) = Unit
                }
                @Suppress("DEPRECATION")
                manager.requestSingleUpdate(provider, listener, Looper.getMainLooper())
            }
        } catch (_: SecurityException) {
            // Android can revoke while-in-use location access after Home/Recents.
            // Optional location must not interrupt an already successful press.
            EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "Location not recorded: Android denied location access", deviceId = profile.id, deviceName = profile.displayName)
        } catch (_: IllegalArgumentException) {
            EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "Location not recorded: provider unavailable", deviceId = profile.id, deviceName = profile.displayName)
        }
    }

    @Suppress("DEPRECATION")
    private fun vibrateSuccess() {
        if (!vibrator.hasVibrator()) return
        vibrator.cancel()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            vibrator.vibrate(VibrationEffect.createOneShot(180, 220))
        } else {
            vibrator.vibrate(180)
        }
    }

    @Suppress("DEPRECATION")
    private fun vibrateFailure() {
        if (!vibrator.hasVibrator()) return
        vibrator.cancel()
        val timings = longArrayOf(0, 220, 140, 220)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            vibrator.vibrate(VibrationEffect.createWaveform(timings, intArrayOf(0, 255, 0, 255), -1))
        } else {
            vibrator.vibrate(timings, -1)
        }
    }

    private fun settingRow(label: String, detail: String? = null, action: () -> Unit) =
        primaryButton(label, action).apply {
            val tint = if (label == "Remove device") colors.error else colors.accent
            val fill = androidx.core.graphics.ColorUtils.blendARGB(colors.surface, tint, 0.065f)
            background = android.graphics.drawable.RippleDrawable(
                ColorStateList.valueOf(androidx.core.graphics.ColorUtils.setAlphaComponent(tint, 44)),
                rounded(fill, 14f), null)
            setTextColor(if (label == "Remove device") colors.error else colors.text)
            textSize = 15f
            gravity = Gravity.START or Gravity.CENTER_VERTICAL
            setPadding(dp(16), dp(12), dp(14), dp(12))
            if (detail != null) {
                val content = android.text.SpannableString("$label\n$detail")
                content.setSpan(android.text.style.RelativeSizeSpan(0.85f), label.length + 1, content.length, 0)
                content.setSpan(android.text.style.ForegroundColorSpan(colors.secondary), label.length + 1, content.length, 0)
                text = content
            }
            val arrow = getDrawable(R.drawable.ic_settings_arrow)?.mutate()?.apply { setTint(tint) }
            setCompoundDrawablesRelativeWithIntrinsicBounds(null, null, arrow, null)
            compoundDrawablePadding = dp(8)
        }

    private fun LinearLayout.settingsGroup(label: String, detail: String, content: LinearLayout): () -> Unit {
        val toggle = settingRow(label, detail) {}
        fun expand(open: Boolean) {
            content.visibility = if (open) View.VISIBLE else View.GONE
            toggle.compoundDrawablesRelative[2]?.level = if (open) 10000 else 0
            toggle.contentDescription = "$label, $detail, " + if (open) "expanded" else "collapsed"
        }
        expand(false)
        toggle.setOnClickListener { expand(content.visibility != View.VISIBLE) }
        addView(toggle, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) })
        addView(content, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(6) })
        return { expand(true) }
    }

    private fun radioHint(profile: BleDeviceProfile? = null): String {
        val config = RadioPreparationSettings(store).config()
        if (config == null || (profile != null && profile.id != config.profileId))
            return "Prepare the connection without pressing."
        val duration = BackgroundConnectionDuration.fromSaved(store.get(BackgroundConnectionDuration.STORE_KEY))
        return if (duration == BackgroundConnectionDuration.OFF) "Paused · Background connections are off"
            else "${config.radioName} · ${duration.label}"
    }

    private fun openRadioSetup(profile: BleDeviceProfile? = null) {
        authenticate("Authenticate to configure car radio automation") { ok ->
            if (ok) startActivity(Intent(this, RadioPreparationActivity::class.java)
                .putExtra(RadioPreparationActivity.EXTRA_PROFILE, profile?.id))
        }
    }

    private fun sectionLabel(value: String) = text(value, 14f, true).apply {
        setTextColor(colors.secondary)
        setPadding(0, dp(6), 0, dp(8))
    }

    private fun pskInput(hintText: String) = EditText(this).apply {
        hint = hintText
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        setTextColor(colors.text)
        setHintTextColor(colors.muted)
    }

    private fun text(value: String, size: Float, bold: Boolean) = TextView(this).apply {
        text = value
        textSize = size
        setTextColor(colors.text)
        gravity = Gravity.CENTER_VERTICAL
        if (bold) setTypeface(typeface, Typeface.BOLD)
    }

    private fun primaryButton(label: String, action: () -> Unit) = Button(this).apply {
        text = label
        isAllCaps = false
        textSize = 14f
        minimumHeight = dp(48)
        setTextColor(colors.onAccent)
        background = rounded(colors.accent, 22f)
        setPadding(dp(12), dp(10), dp(12), dp(10))
        setOnClickListener { action() }
    }

    private fun iconButton(icon: Int, description: String, action: () -> Unit) = ImageButton(this).apply {
        setImageResource(icon)
        contentDescription = description
        setPadding(dp(12), dp(12), dp(12), dp(12))
        imageTintList = ColorStateList.valueOf(colors.text)
        background = selectableBorderlessBackground()
        setOnClickListener { action() }
    }

    private fun rounded(color: Int, radiusDp: Float) = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        setColor(color)
        cornerRadius = dp(radiusDp.toInt()).toFloat()
    }

    private fun selectableBorderlessBackground() = obtainStyledAttributes(
        intArrayOf(android.R.attr.selectableItemBackgroundBorderless),
    ).let { attributes ->
        val drawable = attributes.getDrawable(0)
        attributes.recycle()
        drawable
    }

    private fun toast(message: String) = Toast.makeText(this, message, Toast.LENGTH_SHORT).show()

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()
}
