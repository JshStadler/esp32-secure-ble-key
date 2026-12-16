package dev.logiclabs.remotekey

import android.app.*
import android.appwidget.AppWidgetManager
import android.bluetooth.BluetoothManager
import android.content.Intent
import android.content.Context
import android.net.Uri
import android.os.*
import androidx.core.app.NotificationCompat

/** A foreground owner for independent, short-lived device sessions. All callbacks use the main looper. */
class WidgetPressService : Service() {
    companion object {
        internal const val PREPARE_RADIO = "prepare_radio_connection"
        private var liveService: WidgetPressService? = null
        internal fun cancelRadioPreparation(associationId: Int) {
            liveService?.sessions?.values?.toList()?.filter { it.automatic?.config?.associationId == associationId }
                ?.forEach { it.end("Tap to press") }
        }
        internal fun requestDashboardPress(profileId: String, authorized: Boolean): Boolean {
            val owner = liveService?.sessions?.get(profileId) ?: return false
            owner.start(AppWidgetManager.INVALID_APPWIDGET_ID, java.util.UUID.randomUUID().toString(), authorized,
                SharedPressQueue.Source.APP)
            return true
        }
        /** The foreground dashboard takes over idle links, never an authorized press. */
        internal fun releaseIdleConnection(profileId: String) {
            liveService?.sessions?.get(profileId)?.takeIf { !it.window.busy }?.let { it.end(it.message) }
        }
        internal fun cancellationIntent(context: Context, profileId: String, requestId: String) =
            Intent(context, WidgetPressService::class.java).setAction("cancel")
                .setData(Uri.parse("remotekey://widget-action/cancel/$requestId"))
                .putExtra("cancel_profile_id", profileId).putExtra("cancel_request_id", requestId)
    }
    internal interface Connection {
        val isRunning: Boolean
        fun start(key: String, address: String?, preferCached: Boolean)
        fun prioritizePress() {}
        fun press()
        fun stop()
    }
    private val handler = Handler(Looper.getMainLooper())
    private val requests = WidgetRequestLedger()
    private val sessions = linkedMapOf<String, DeviceSession>()
    private val store by lazy { SecureStore(this) }
    // Dependencies keep session lifecycle and dispatch testable without a physical radio or keystore.
    internal var readSetting: (String) -> String? = { store.get(it) }
    internal var loadProfiles: () -> List<BleDeviceProfile> = { DeviceProfileRepository(store).load() }
    internal var readRadioConfig: () -> RadioPreparationConfig? = { RadioPreparationSettings(store).config() }
    internal var readRadioEvent: () -> String? = { RadioPreparationSettings(store).eventToken() }
    internal var claimRadioEvent: (String) -> Long? = { RadioPreparationSettings(store).claimEvent(it,
        android.provider.Settings.Global.getInt(contentResolver, android.provider.Settings.Global.BOOT_COUNT, -1), now()) }
    internal var createConnection: (BleDeviceProfile, BleCarKeyClient.Listener) -> Connection = { target, listener ->
        val ble = BleCarKeyClient(this, getSystemService(BluetoothManager::class.java), target, listener)
        object : Connection {
            override val isRunning get() = ble.isRunning
            override fun start(key: String, address: String?, preferCached: Boolean) = ble.start(key, address, preferCached)
            override fun prioritizePress() = ble.prioritizePress()
            override fun press() = ble.press()
            override fun stop() = ble.stop()
        }
    }
    private var lastStartId = 0
    override fun onCreate() { super.onCreate(); liveService = this }
    override fun onBind(intent: Intent?) = null
    private fun now() = SystemClock.elapsedRealtime()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        if (!foreground()) {
            sessions.values.toList().forEach { it.end("Not sent — unable to start Bluetooth", updateService = false) }
            stopSelf(lastStartId)
            return START_NOT_STICKY
        }
        when (intent?.action) {
            PREPARE_RADIO -> {
                prepareRadio(intent)
                stopIfIdle()
                return START_NOT_STICKY
            }
            "cancel" -> {
                val profileId = intent.getStringExtra("cancel_profile_id")
                val requestId = intent.getStringExtra("cancel_request_id")
                if (profileId != null && requestId != null) SharedPressQueue.cancel(profileId, requestId)
                stopIfIdle()
                return START_NOT_STICKY
            }
            "close" -> {
                val owner = sessions[intent.getStringExtra("cancel_profile_id")]
                if (owner != null && !owner.window.busy && owner.session == intent.getStringExtra("cancel_request_id"))
                    owner.end("Tap to press")
                stopIfIdle()
                return START_NOT_STICKY
            }
        }
        val requestId = intent?.getStringExtra("request_id")
        val requestedAt = intent?.getLongExtra("requested_at", -1) ?: -1
        if (!requests.accept(requestId, requestedAt, now())) { stopIfIdle(); return START_NOT_STICKY }
        val widgetId = intent?.getIntExtra("widget_id", AppWidgetManager.INVALID_APPWIDGET_ID) ?: AppWidgetManager.INVALID_APPWIDGET_ID
        val id = PressWidgetProvider.deviceId(this, widgetId)
        if (id != null && SharedPressQueue[id] != null) {
            EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "Widget tap ignored: device already has a queued or sending press", deviceId = id)
            stopIfIdle(); return START_NOT_STICKY
        }
        // One in-flight action per device; another device's request never blocks or replaces it.
        if (sessions[id]?.window?.busy == true) return START_NOT_STICKY
        val target = loadProfiles().firstOrNull { it.id == id }
        val psk = target?.let { readSetting(it.pskStoreKey) }
        val error = when {
            target == null -> "Not sent — configure this widget again"
            intent?.getStringExtra("device_snapshot") != target.toString() -> "Not sent — widget changed; tap again"
            psk.isNullOrBlank() -> "Not sent — set the device key in Remote Key"
            readSetting("${target.pskStoreKey}_pending_change") != null -> "Not sent — recover the key change in Remote Key"
            else -> BluetoothAvailability.read(this, getSystemService(BluetoothManager::class.java)).message
        }
        if (error != null) {
            PressWidgetProvider.render(this, widgetId, error)
            stopIfIdle()
            return START_NOT_STICKY
        }
        target!!; psk!!
        var owner = sessions[target.id]
        if (owner != null && (owner.profile != target || owner.key != psk || owner.client?.isRunning != true)) {
            owner.end("Tap to press", updateService = false)
            owner = null
        }
        if (owner == null) {
            owner = DeviceSession(target, psk)
            sessions[target.id] = owner
        }
        owner.start(widgetId, requestId!!, intent?.getBooleanExtra("authenticated", false) == true)
        return START_NOT_STICKY
    }

    private fun prepareRadio(intent: Intent) {
        val config = RadioPreparationConfig.decode(intent.getStringExtra("radio_config")) ?: return
        val token = intent.getStringExtra("radio_event") ?: return
        if (config != readRadioConfig() || token != readRadioEvent()) return
        val started = claimRadioEvent(token) ?: return
        val target = loadProfiles().firstOrNull { it.id == config.profileId && it.type == BleDeviceType.CAR } ?: return
        val key = readSetting(target.pskStoreKey)?.takeIf { it.isNotBlank() } ?: return
        val duration = BackgroundConnectionDuration.fromSaved(readSetting(BackgroundConnectionDuration.STORE_KEY))
        if (duration == BackgroundConnectionDuration.OFF || sessions[target.id] != null || SharedPressQueue[target.id] != null ||
            readSetting("${target.pskStoreKey}_pending_change") != null ||
            BluetoothAvailability.read(this, getSystemService(BluetoothManager::class.java)) != BluetoothAvailability.AVAILABLE) return
        if ((target.defaultAddress ?: readSetting(target.addressStoreKey))?.equals(config.espAddress, true) != true) return
        if (!BackgroundDeviceConnections.acquire(target.id)) {
            EventLog.add(this, EventLog.Kind.DIAGNOSTIC, "Radio automation skipped: ESP has an active operation", deviceId = target.id)
            return
        }
        val owner = DeviceSession(target, key)
        sessions[target.id] = owner
        owner.prepare(config, token, duration, started)
    }

    private inner class DeviceSession(val profile: BleDeviceProfile, val key: String) {
        val window = WidgetPressWindow()
        var client: Connection? = null
        var session = ""
        var message = "Connecting…"
        private var generation = 0
        private var widgetId = AppWidgetManager.INVALID_APPWIDGET_ID
        private var authenticated = false
        private var ready = false
        private var connected = false
        var automatic: RadioPreparationWindow? = null
            private set
        private var automaticEvent: String? = null
        private var source = SharedPressQueue.Source.WIDGET
        private var feedbackReset: Runnable? = null
        private fun current() = sessions[profile.id] === this
        fun start(widget: Int, requestId: String, authorized: Boolean,
            source: SharedPressQueue.Source = SharedPressQueue.Source.WIDGET) {
            if (window.busy || SharedPressQueue[profile.id] != null) return
            automatic = null; automaticEvent = null
            this.source = source
            clearFeedback()
            session = requestId; widgetId = widget; authenticated = authorized
            val timeout = PressConnectionTimeout.milliseconds(readSetting(PressConnectionTimeout.STORE_KEY))
            val started = now()
            if (!window.tap(started, requestId, timeout)) return
            if (!SharedPressQueue.begin(profile.id, requestId, source, started + timeout) { cancelPress(requestId) }) {
                window.cancel(); return
            }
            log("Queued ${source.name.lowercase()} press; connection deadline ${timeout / 1_000}s")
            publish(if (ready) "Sending…" else "Connecting…")
            scheduleCheck()
            if (client == null) connect() else dispatchIfReady()
            if (!ready && window.busy && !window.dispatched) client?.prioritizePress()
        }
        fun prepare(config: RadioPreparationConfig, token: String, duration: BackgroundConnectionDuration, started: Long) {
            automatic = RadioPreparationWindow(config, started, duration.milliseconds)
            automaticEvent = token
            session = "radio:$token"
            log("Radio disconnected; preparing connection only for ${duration.label}. No press queued")
            publish("Connecting only…")
            scheduleCheck()
            val owned = generation
            // Brief radio dropouts are cancelled by a reconnect before this delay ends.
            handler.postDelayed({
                if (!current() || generation != owned || automatic == null) return@postDelayed
                if (validAutomatic()) connect() else end("Tap to press")
            }, 1_500)
        }
        private fun validAutomatic(): Boolean {
            val lease = automatic ?: return false
            return lease.valid(now(), readRadioConfig()) && automaticEvent == readRadioEvent() &&
                loadProfiles().firstOrNull { it.id == profile.id } == profile && readSetting(profile.pskStoreKey) == key &&
                readSetting("${profile.pskStoreKey}_pending_change") == null
        }
        fun cancelPress(requestId: String?) {
            if (!window.cancelPending(requestId)) return
            log("${source.name.lowercase()} press canceled before sending; connection attempt retained")
            clearFeedback()
            publish("Canceled • connecting only")
            SharedPressQueue.finish(profile.id, session, "Canceled before sending", now())
            scheduleCheck() // Keep the original connection deadline.
            val owned = generation
            val canceledSession = session
            feedbackReset = Runnable {
                feedbackReset = null
                if (!current() || owned != generation || canceledSession != session || window.busy) return@Runnable
                if (window.connectingOnly) publish("Connecting only…")
                else if (ready) publish("Connected")
            }.also { handler.postDelayed(it, 3_000) }
            dispatchIfReady()
        }
        private val tick = object : Runnable {
            override fun run() {
                if (!current()) return
                if (automatic != null) {
                    if (!validAutomatic()) { log("Automatic connection window ended"); end("Tap to press"); return }
                    scheduleCheck(); return
                }
                val timeout = window.timeout(now())
                when {
                    timeout != null -> { finishRequest(false, timeout); return }
                    window.expired(now()) -> { end("Tap to press"); return }
                }
                if (window.active) scheduleCheck()
            }
        }
        private fun scheduleCheck() {
            handler.removeCallbacks(tick)
            handler.postDelayed(tick, automatic?.remaining(now())?.coerceAtLeast(1) ?: window.nextCheckDelay(now()))
        }
        private fun connect() {
            val owned = ++generation
            fun live() = current() && owned == generation && client != null
            val listener = object : BleCarKeyClient.Listener {
                override fun onState(state: BleCarKeyClient.State, message: String) {
                    if (!live()) return
                    log("${state.name}: $message")
                    connected = state == BleCarKeyClient.State.CONNECTED
                    PressWidgetProvider.connection(this@WidgetPressService, profile.id, "widget", state == BleCarKeyClient.State.CONNECTED)
                    if (state != BleCarKeyClient.State.CONNECTED) ready = false
                    if (automatic != null) {
                        if (state == BleCarKeyClient.State.DISCONNECTED || !validAutomatic()) end("Tap to reconnect")
                        else publish(if (ready) "Connected" else "Connecting only…")
                    } else if (state == BleCarKeyClient.State.DISCONNECTED) {
                        if (window.busy || window.connectingOnly) finishRequest(false, if (window.dispatched) "Unable to confirm — check the device" else "Not sent — $message")
                        else end("Tap to reconnect")
                    } else if (state == BleCarKeyClient.State.RETRYING && !window.busy && !window.connectingOnly) end("Tap to reconnect")
                }
                override fun onReadyChanged(ready: Boolean) { if (live()) {
                    this@DeviceSession.ready = ready
                    if (automatic != null && ready) {
                        if (validAutomatic()) publish("Ready • connection only") else end("Tap to press")
                    } else {
                        publish(message)
                        dispatchIfReady()
                    }
                } }
                override fun onDeviceAddress(address: String) { if (live()) store.put(profile.addressStoreKey, address) }
                override fun onDeviceState(state: String) {
                    if (live()) PressWidgetProvider.deviceState(this@WidgetPressService, profile.id, "widget", state)
                }
                override fun onCheckingReceipt() {
                    if (live() && window.dispatched) {
                        SharedPressQueue.checking(profile.id, session)
                        publish("Checking result…")
                    }
                }
                override fun onCommandResult(success: Boolean, message: String) { if (live() && window.dispatched) finishRequest(success, message) }
                override fun onDiagnostic(message: String) { if (live()) log(message) }
                override fun onPskUpdateResult(success: Boolean, message: String) {}
                override fun onOtaProgress(sent: Int, total: Int) {}
                override fun onOtaResult(success: Boolean, message: String) {}
            }
            if (!BackgroundDeviceConnections.acquire(profile.id)) {
                end("Not sent — device has an active operation"); return
            }
            val automaticTarget = automatic?.config?.espAddress
            client = createConnection(if (automaticTarget != null) profile.copy(defaultAddress = automaticTarget) else profile, listener)
            client!!.start(key, automaticTarget ?: readSetting(profile.addressStoreKey) ?: profile.defaultAddress,
                automaticTarget != null || (readSetting(profile.preferCachedStoreKey)?.toBooleanStrictOrNull() ?: (profile.defaultAddress != null)))
        }
        private fun dispatchIfReady() {
            if (!current() || !ready || (!window.busy && !window.connectingOnly) || window.dispatched) return
            window.timeout(now())?.let { finishRequest(false, it); return }
            if ((source == SharedPressQueue.Source.WIDGET && PressWidgetProvider.deviceId(this@WidgetPressService, widgetId) != profile.id) ||
                loadProfiles().firstOrNull { it.id == profile.id } != profile || readSetting(profile.pskStoreKey) != key ||
                readSetting("${profile.pskStoreKey}_pending_change") != null ||
                (readSetting("require_auth") != "false" && !authenticated)) {
                finishRequest(false, "Not sent — device setup changed; tap again")
                return
            }
            if (window.connectingOnly) {
                val duration = BackgroundConnectionDuration.fromSaved(readSetting(BackgroundConnectionDuration.STORE_KEY))
                window.complete(now(), duration.milliseconds)
                log("Connected after cancellation; no button command sent")
                if (duration == BackgroundConnectionDuration.OFF) end("Canceled • disconnected")
                else {
                    publish(if (feedbackReset != null) "Canceled • connected" else "Ready • ${duration.label}")
                    scheduleCheck()
                }
                return
            }
            if (window.claim(now()) && SharedPressQueue.markDispatched(profile.id, session)) {
                scheduleCheck(); publish("Sending…"); client?.press()
            }
        }
        private fun finishRequest(success: Boolean, result: String) {
            if (!window.busy && !window.connectingOnly) return
            val wasSent = window.dispatched
            val duration = BackgroundConnectionDuration.fromSaved(readSetting(BackgroundConnectionDuration.STORE_KEY))
            window.complete(now(), duration.milliseconds)
            log("${source.name.lowercase()} action: $result elapsedMs=${window.elapsed(now())}")
            if (success && wasSent) {
                EventLog.addSessionPress(this@WidgetPressService, "${profile.displayName} remote button pressed (${source.name.lowercase()})", session, profile.id, profile.displayName)
                if (readSetting(profile.recordLocationStoreKey) == "true") OperationLocationRecorder.capture(this@WidgetPressService, profile, session)
                if (duration == BackgroundConnectionDuration.OFF) {
                    window.cancel()
                    closeClient()
                    publish("Pressed • disconnected")
                } else {
                    publish("Pressed • ready for ${duration.label}")
                    scheduleCheck()
                }
                val owned = generation
                val completedSession = session
                feedbackReset = Runnable {
                    feedbackReset = null
                    if (!current() || owned != generation || completedSession != session || window.busy) return@Runnable
                    if (duration == BackgroundConnectionDuration.OFF) end("Tap to press")
                    else publish("Ready • ${duration.label}")
                }.also { handler.postDelayed(it, 3_000) }
            } else {
                val outcome = if (wasSent && !result.startsWith("Not sent")) "Unable to confirm — check the device" else result
                SharedPressQueue.finish(profile.id, session, outcome, now())
                end(outcome)
                return
            }
            SharedPressQueue.finish(profile.id, session, "Pressed", now())
        }
        fun log(value: String) = EventLog.add(this@WidgetPressService, EventLog.Kind.DIAGNOSTIC,
            "Background ${profile.displayName}: $value", deviceId = profile.id, deviceName = profile.displayName)
        private fun publish(value: String) {
            message = value
            BackgroundDeviceConnections.publish(profile.id, BackgroundDeviceConnections.Snapshot(value, connected, ready))
            PressWidgetProvider.publish(this@WidgetPressService, profile.id, value, window.busy, window.cancellationId)
            foreground()
        }
        private fun clearFeedback() { feedbackReset?.let(handler::removeCallbacks); feedbackReset = null }
        private fun closeClient() {
            generation++ // Invalidate ownership before synchronous teardown callbacks.
            val old = client; client = null; ready = false; connected = false
            old?.stop()
            PressWidgetProvider.connection(this@WidgetPressService, profile.id, "widget", false)
        }
        fun end(status: String, updateService: Boolean = true) {
            if (!current()) return
            val finalStatus = if (window.dispatched) "Unable to confirm — check the device" else status
            sessions.remove(profile.id)
            automatic = null; automaticEvent = null
            window.cancel()
            handler.removeCallbacks(tick)
            clearFeedback()
            closeClient()
            // An idle widget link may be closed while a newer dashboard request
            // already owns this slot. Its teardown must not overwrite that UI.
            if (SharedPressQueue[profile.id]?.let { it.id != session } != true)
                PressWidgetProvider.publish(this@WidgetPressService, profile.id, finalStatus)
            SharedPressQueue.finish(profile.id, session, finalStatus, now())
            BackgroundDeviceConnections.remove(profile.id)
            if (updateService) { if (sessions.isEmpty()) stopIfIdle() else foreground() }
        }
    }
    private fun stopIfIdle() { if (sessions.isEmpty()) stopSelf(lastStartId) }
    private fun foreground(): Boolean {
        val channel = "widget_ble_connection"
        if (Build.VERSION.SDK_INT >= 26) getSystemService(NotificationManager::class.java)
            .createNotificationChannel(NotificationChannel(channel, "Background Bluetooth connections", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val owners = sessions.values.toList()
        val text = owners.joinToString(" • ") { "${it.profile.displayName}: ${it.message}" }.ifEmpty { "Connecting…" }
        val notification = NotificationCompat.Builder(this, channel).setSmallIcon(R.drawable.ic_key_notification)
            .setContentTitle(if (owners.size == 1) owners.single().profile.displayName else "Remote Key connections")
            .setContentText(text).setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(open).setOngoing(true).setSilent(true)
        owners.filter { !it.window.dispatched }.take(3).forEach { owner ->
            val action = if (owner.window.busy) "cancel" else "close"
            val actionIntent = cancellationIntent(this, owner.profile.id, owner.session).setAction(action)
                .setData(Uri.parse("remotekey://widget-action/$action/${owner.session}"))
            val pending = if (Build.VERSION.SDK_INT >= 26) PendingIntent.getForegroundService(this, 1,
                actionIntent, PendingIntent.FLAG_IMMUTABLE)
            else PendingIntent.getService(this, 1, actionIntent, PendingIntent.FLAG_IMMUTABLE)
            notification.addAction(0, "${if (owner.window.busy) "Cancel" else "Disconnect"} ${owner.profile.displayName}", pending)
        }
        return try { startForeground(261, notification.build()); true } catch (_: RuntimeException) { false }
    }
    override fun onDestroy() {
        if (liveService === this) liveService = null
        sessions.values.toList().forEach { it.end("Tap to press", updateService = false) }
        handler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }
}
