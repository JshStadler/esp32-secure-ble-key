package dev.logiclabs.remotekey

import android.annotation.SuppressLint
import android.bluetooth.*
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.os.SystemClock
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.UUID

/** All state and ATT requests are confined to the main dispatcher. */
@SuppressLint("MissingPermission")
class BleCarKeyClient(private val context: Context, private val bluetoothManager: BluetoothManager,
    private val profile: BleDeviceProfile, private val listener: Listener,
    private var proofResult: ((Boolean) -> Unit)? = null) {
    interface Listener {
        fun onState(state: State, message: String)
        fun onReadyChanged(ready: Boolean)
        fun onDeviceAddress(address: String)
        fun onDeviceState(state: String)
        fun onCheckingReceipt() {}
        fun onCommandResult(success: Boolean, message: String)
        fun onPskUpdateResult(success: Boolean, message: String)
        fun onDiagnostic(message: String)
        fun onOtaProgress(sent: Int, total: Int)
        fun onOtaResult(success: Boolean, message: String)
    }
    enum class State { DISCONNECTED, SCANNING, CONNECTING, CONNECTED, RETRYING }
    companion object {
        const val UPDATE_REQUIRED = "Install device firmware 3.1 or newer"
        private val CCCD_UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    }
    private val handler = Handler(Looper.getMainLooper())
    private var epoch = 0
    private var stage = "idle"
    private var gatt: BluetoothGatt? = null
    private var scanCallback: ScanCallback? = null
    private var challenge: BluetoothGattCharacteristic? = null
    private var command: BluetoothGattCharacteristic? = null
    private var status: BluetoothGattCharacteristic? = null
    private var pskUpdate: BluetoothGattCharacteristic? = null
    private var registry: BluetoothGattCharacteristic? = null
    private var accessCallback: ((AccessProtocol.Directory?, String?) -> Unit)? = null
    private var maintenanceSubscribed = false
    private var startedAt = 0L
    private var commandAt = 0L
    private val owner get() = AccessProtocol.slot(psk) == 0
    private var otaControl: BluetoothGattCharacteristic? = null
    private var otaData: BluetoothGattCharacteristic? = null
    private var otaStatus: BluetoothGattCharacteristic? = null
    private var live: BluetoothGattCharacteristic? = null
    private var stream: GateStream? = null
    private var subscriptionAttempted = false
    private var snapshotOnly = false
    private var lastGateState: String? = null
    private var pushedDuringCommand = false
    private var deviceState: BluetoothGattCharacteristic? = null
    private val recovery = PressRecovery()
    private var exchange: KeyExchange? = null
    private val pendingCommand get() = exchange?.op
    private var phoneRssi: Int? = null
    private val phoneRssiRequest = PhoneRssiRequest()
    val supportsSafePskUpdate get() = ready && owner && securePskSupported
    private var nonce: ByteArray? = null
    private var readValue = byteArrayOf()
    private var psk = ""
    private var ready = false
    private var stopped = true
    val isRunning get() = !stopped
    val canRestartConnection get() = accessCallback == null && ConnectionPreferences.canRestart(
        pressPending = recovery.pending,
        keyChangePending = pskRequest != null, firmwarePending = otaInFlight,
        radioPending = radioCallback != null, firmwarePicker = false)
    private var reconnectAddress: String? = null
    private var preferDirect = false
    private var attemptingDirect = false
    private var directFailures = 0
    private var retryFailures = 0
    private var receiptNotifications = false
    private var skipNextSubscription = false
    private var securePskSupported = false
    private var healthSupported = false
    private var gateSignalSupported = false
    private var gateFirmware: DeviceHealth? = null
    private var radioSupported = false
    private var radioPowerSupported = false
    private var radioDualPowerSupported = false
    private var healthCallback: ((DeviceHealth?, String?) -> Unit)? = null
    private var healthGeneration = 0
    private var radioCallback: ((Boolean, String) -> Unit)? = null
    private var radioResponse: String? = null
    private var radioWritePending = false
    private var radioGeneration = 0
    private var pendingNewPsk: String? = null
    private var pskRequest: PskUpdateProtocol.Request? = null
    private var compact = false
    private var negotiatedMtu = 23
    private var delayMtu = false
    private var otaImage: ByteArray? = null
    private var otaOffset = 0
    private var otaInFlight = false
    private var otaWaitingForReady = false
    private var otaStartWriteComplete = false
    private var otaChunkPending = false
    private var otaFinishing = false
    private var otaGeneration = 0
    private var otaResponse: String? = null
    private val queue = GattOperationQueue(
        schedule = { delay, action -> val task = Runnable(action); handler.postDelayed(task, delay); { handler.removeCallbacks(task) } },
        failed = { fail(it) }, idle = { publishReady() },
    )
    private val scanner get() = bluetoothManager.adapter?.bluetoothLeScanner
    private fun diagnostic(message: String) = listener.onDiagnostic("session=$epoch stage=$stage $message")
    private fun later(delay: Long, action: () -> Unit) {
        val generation = epoch
        handler.postDelayed({ if (!stopped && generation == epoch) action() }, delay)
    }
    private fun dispatch(g: BluetoothGatt, action: () -> Unit) {
        handler.post { if (!stopped && gatt === g) action() }
    }
    val readyForRequest: Boolean get() = !stopped && ready && nonce?.size == 16 && !queue.busy &&
        pendingCommand == null && pskRequest == null && !otaInFlight && radioCallback == null &&
        healthCallback == null && accessCallback == null && !recovery.pending
    private fun publishReady() = listener.onReadyChanged(readyForRequest)
    fun start(key: String, cachedAddress: String?, useCachedAddress: Boolean) {
        teardown()
        stopped = false
        startedAt = SystemClock.elapsedRealtime()
        psk = key
        if (!requireBluetooth()) return
        preferDirect = useCachedAddress
        reconnectAddress = if (useCachedAddress) cachedAddress else profile.defaultAddress
        attemptingDirect = useCachedAddress && reconnectAddress != null
        if (attemptingDirect) {
            listener.onState(State.CONNECTING, "Connecting to cached device…")
            val device = runCatching { bluetoothManager.adapter?.getRemoteDevice(reconnectAddress) }.getOrNull()
            if (device == null) scan() else connect(device)
        } else scan()
    }
    fun stop(manual: Boolean = true) {
        recovery.clear()
        stopped = manual
        teardown()
        listener.onState(State.DISCONNECTED, "Disconnected")
        listener.onReadyChanged(false)
    }
    fun scanFallback() {
        preferDirect = false
        reconnectAddress = profile.defaultAddress
        directFailures = 0
        teardown()
        stopped = false
        scan()
    }
    // This only expedites transport setup. The original owner still has to
    // claim the unexpired tap and mark it dispatched before writing PRESS.
    fun prioritizePress() {
        if (stopped || ready || recovery.pending || proofResult != null) return
        val tap = SharedPressQueue[profile.id] ?: return
        val now = SystemClock.elapsedRealtime()
        if (tap.dispatched || now >= tap.deadline) return
        if (stage == "backoff") {
            diagnostic("Tap interrupted retry delay")
            start(psk, reconnectAddress, preferDirect)
        }
        if (!attemptingDirect || stage != "connect") return
        val delay = tap.scanDelay(SystemClock.elapsedRealtime(), startedAt) ?: return
        later(delay) {
            if (stage == "connect" && SharedPressQueue[profile.id] === tap) tryPressScan()
        }
    }
    private fun tryPressScan(): Boolean {
        if (!attemptingDirect || recovery.pending || proofResult != null || stopped) return false
        val now = SystemClock.elapsedRealtime()
        val budget = SharedPressQueue[profile.id]?.claimScan(now) ?: return false
        diagnostic("Direct link unavailable after ${now - startedAt}ms, scanning cached address for ${budget}ms")
        teardown()
        startedAt = now
        scan(budget) // Keep the exact target address, including user-defined profiles.
        return true
    }
    private fun scan(timeoutMs: Long = 10_000) {
        if (!requireBluetooth()) return
        attemptingDirect = false
        stage = "scan"
        listener.onState(State.SCANNING, "Scanning…")
        val generation = epoch
        val callback = object : ScanCallback() {
            override fun onScanResult(type: Int, result: ScanResult) {
                handler.post { if (!stopped && generation == epoch && scanCallback === this) acceptScan(result) }
            }
            override fun onBatchScanResults(results: MutableList<ScanResult>) { results.forEach { onScanResult(0, it) } }
            override fun onScanFailed(errorCode: Int) {
                handler.post { if (!stopped && generation == epoch && scanCallback === this) fail("Scan error ($errorCode)") }
            }
        }
        scanCallback = callback
        val scan = scanner ?: return fail("Bluetooth is off")
        val target = reconnectAddress ?: profile.defaultAddress
        val filters = if (target != null) listOf(ScanFilter.Builder().setDeviceAddress(target).build()) else
            listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(profile.serviceUuid)).build())
        try { scan.startScan(filters, ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(), callback) }
        catch (_: Exception) { return fail("Android could not start scanning") }
        later(timeoutMs) { if (scanCallback === callback) fail("Device not found") }
    }
    private fun acceptScan(result: ScanResult) {
        if (gatt != null) return
        val target = reconnectAddress ?: profile.defaultAddress
        val matches = if (target != null) result.device.address.equals(target, true) else
            result.device.name == profile.advertisedName || result.scanRecord?.serviceUuids?.any { it.uuid == profile.serviceUuid } == true
        if (!matches) return
        diagnostic("Scan matched ${result.device.address}, RSSI ${result.rssi} dBm scanMs=${SystemClock.elapsedRealtime() - startedAt}")
        stopScan()
        connect(result.device)
    }
    private fun stopScan() {
        val callback = scanCallback
        scanCallback = null
        if (callback != null) runCatching { scanner?.stopScan(callback) }
    }
    private fun connect(device: BluetoothDevice) {
        if (!requireBluetooth()) return
        stage = "connect"
        listener.onState(State.CONNECTING, "Connecting…")
        gatt = try { device.connectGatt(context, false, callback, BluetoothDevice.TRANSPORT_LE) } catch (_: Exception) { null }
        if (gatt == null) return fail("Android could not create a Bluetooth connection")
        later(18_000) { if (!ready) fail("Connection setup timed out at $stage") }
    }
    private val callback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, code: Int, state: Int) = dispatch(g) {
            diagnostic("GATT status=$code state=$state address=${g.device.address}")
            if (code != BluetoothGatt.GATT_SUCCESS || state == BluetoothProfile.STATE_DISCONNECTED) fail("Bluetooth disconnected (status=$code)")
            else if (state == BluetoothProfile.STATE_CONNECTED && stage == "connect") {
                reconnectAddress = g.device.address
                stage = "mtu"
                diagnostic("link ms=" + (SystemClock.elapsedRealtime() - startedAt))
                // Try immediately. Give slow stacks the settling window only
                // when this setup stage previously failed. A dropped press
                // must not delay a read-only receipt query.
                later(if (delayMtu) 300 else 0) {
                    queue.enqueue("mtu", { g.requestMtu(517) }) {
                        delayMtu = false
                        stage = "services"
                        queue.enqueue("services", { g.discoverServices() }) { configureServices(g) }
                    }
                }
            }
        }
        override fun onMtuChanged(g: BluetoothGatt, mtu: Int, code: Int) = dispatch(g) {
            diagnostic("MTU=$mtu status=$code")
            if (code == BluetoothGatt.GATT_SUCCESS) negotiatedMtu = mtu
            queue.complete("mtu", code == BluetoothGatt.GATT_SUCCESS)
        }
        override fun onServicesDiscovered(g: BluetoothGatt, code: Int) = dispatch(g) {
            diagnostic("Service discovery status=$code")
            queue.complete("services", code == BluetoothGatt.GATT_SUCCESS)
        }
        override fun onDescriptorWrite(g: BluetoothGatt, d: BluetoothGattDescriptor, code: Int) = dispatch(g) {
            diagnostic("Descriptor ${d.characteristic.uuid} status=$code")
            queue.complete("notify:${d.characteristic.uuid}", code == BluetoothGatt.GATT_SUCCESS)
        }
        @Deprecated("Deprecated in API 33")
        override fun onCharacteristicRead(g: BluetoothGatt, c: BluetoothGattCharacteristic, code: Int) {
            @Suppress("DEPRECATION") val value = c.value?.copyOf() ?: byteArrayOf()
            receiveRead(g, c, value, code)
        }
        override fun onCharacteristicRead(g: BluetoothGatt, c: BluetoothGattCharacteristic, value: ByteArray, code: Int) = receiveRead(g, c, value.copyOf(), code)
        @Deprecated("Deprecated in API 33")
        override fun onCharacteristicChanged(g: BluetoothGatt, c: BluetoothGattCharacteristic) {
            @Suppress("DEPRECATION") val value = c.value?.copyOf() ?: byteArrayOf()
            receiveNotification(g, c, value)
        }
        override fun onCharacteristicChanged(g: BluetoothGatt, c: BluetoothGattCharacteristic, value: ByteArray) = receiveNotification(g, c, value.copyOf())
        override fun onCharacteristicWrite(g: BluetoothGatt, c: BluetoothGattCharacteristic, code: Int) = dispatch(g) {
            if (c.uuid != profile.otaDataUuid) diagnostic("Write ${c.uuid} status=$code")
            queue.complete("write:${c.uuid}", code == BluetoothGatt.GATT_SUCCESS)
        }
        override fun onReadRemoteRssi(g: BluetoothGatt, rssi: Int, code: Int) = dispatch(g) {
            phoneRssiRequest.complete(if (code == BluetoothGatt.GATT_SUCCESS) rssi else null)
        }
    }
    private fun receiveRead(g: BluetoothGatt, c: BluetoothGattCharacteristic, value: ByteArray, code: Int) = dispatch(g) {
        readValue = value
        diagnostic("Read ${c.uuid} status=$code bytes=${value.size}")
        queue.complete("read:${c.uuid}", code == BluetoothGatt.GATT_SUCCESS)
    }
    private fun receiveNotification(g: BluetoothGatt, c: BluetoothGattCharacteristic, value: ByteArray) = dispatch(g) {
        when (c.uuid) {
            profile.liveUuid -> receiveGateState(value)
            profile.statusUuid -> receiveStatus(value)
            profile.otaStatusUuid -> handleOtaStatus(value.toString(Charsets.UTF_8))
        }
        publishReady()
    }
    private fun configureServices(g: BluetoothGatt) {
        val service = g.getService(profile.serviceUuid) ?: return fail("${profile.displayName} service not found")
        challenge = service.getCharacteristic(profile.challengeUuid)
        command = service.getCharacteristic(profile.commandUuid)
        compact = KeyExchange.requiresCompact(negotiatedMtu)
        if (compact) diagnostic("Compact commands (press only), MTU=$negotiatedMtu")
        status = service.getCharacteristic(profile.statusUuid)
        pskUpdate = service.getCharacteristic(profile.pskUpdateUuid)
        otaControl = service.getCharacteristic(profile.otaControlUuid)
        otaData = service.getCharacteristic(profile.otaDataUuid)
        otaStatus = service.getCharacteristic(profile.otaStatusUuid)
        deviceState = if (compact) null else service.getCharacteristic(profile.deviceStateUuid)
        if (challenge == null || command == null || status == null) return fail("Required BLE characteristics missing")
        registry = service.getCharacteristic(UUID.fromString(profile.commandUuid.toString().dropLast(2) + "9d"))
        stage = "subscribe"
        diagnostic("services ms=" + (SystemClock.elapsedRealtime() - startedAt))
        if (!compact && profile.responseMode == BleResponseMode.NOTIFICATIONS) {
            if (skipNextSubscription) {
                skipNextSubscription = false
                diagnostic("Reading signed receipts after subscription timeout")
            } else {
                stage = "subscribe receipts"
                enableNotifications(g, status!!, onFailure = {
                    stage = "identity"
                    diagnostic("Reading signed receipts after $it")
                }, fatalTimeout = true) {
                    receiptNotifications = true
                    stage = "identity"
                }
                if (gatt !== g) return
            }
        }
        val identity = service.getCharacteristic(profile.identityUuid) ?: return fail(UPDATE_REQUIRED)
        read(identity) { bytes ->
            if (bytes.size <= 16) return@read fail(UPDATE_REQUIRED)
            val value = bytes.copyOfRange(16, bytes.size).decodeToString()
            val fields = value.split('|')
            val caps = fields.last().split(',')
            if (fields.size != 5 || fields[0] != "blekey" || fields[1] != "3" ||
                fields[2] != profile.securityBinding || "key3" !in caps || "access1" !in caps) return@read fail(UPDATE_REQUIRED)
            if (profile.supportsLiveState) {
                gateFirmware = DeviceHealth.gateIdentity(value)
                if ("live1" in caps) live = service.getCharacteristic(profile.liveUuid)
            }
            securePskSupported = !compact && owner && "psk2" in caps
            healthSupported = !compact && "health1" in caps
            gateSignalSupported = !compact && profile.supportsLiveState && "signal1" in caps
            radioSupported = !compact && "radio1" in caps
            radioPowerSupported = !compact && "radio2" in caps
            radioDualPowerSupported = !compact && "radio3" in caps
            nonce = bytes.copyOf(16)
            val id = recovery.query(SystemClock.elapsedRealtime())
            when {
                id != null -> sendCommand(KeyExchange.QUERY, id)
                recovery.pending -> fail("Receipt query expired")
                else -> sendCommand(KeyExchange.PROVE)
            }
        }
    }
    private fun enableNotifications(g: BluetoothGatt, c: BluetoothGattCharacteristic,
                                    onFailure: ((String) -> Unit)? = null, fatalTimeout: Boolean = false,
                                    done: () -> Unit = {}) {
        if (stopped || gatt !== g) return
        queue.enqueue("notify:${c.uuid}", {
            val descriptor = c.getDescriptor(CCCD_UUID)
            if (descriptor == null || !g.setCharacteristicNotification(c, true)) false
            else if (Build.VERSION.SDK_INT >= 33) g.writeDescriptor(descriptor, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) == BluetoothStatusCodes.SUCCESS
            else {
                @Suppress("DEPRECATION")
                descriptor.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                @Suppress("DEPRECATION")
                g.writeDescriptor(descriptor)
            }
        }, onFailure, fatalTimeout, done)
    }
    private fun subscribeMaintenance() {
        if (maintenanceSubscribed) return
        val g = gatt ?: return
        val characteristic = otaStatus ?: return
        maintenanceSubscribed = true
        enableNotifications(g, characteristic)
    }

    internal fun manage(change: AccessProtocol.Change, done: (AccessProtocol.Directory?, String?) -> Unit) {
        val c = registry
        val current = nonce
        if (!owner) return done(null, "Owner access required.")
        if (!readyForRequest || current == null) return done(null, "Connection busy. Refresh the list.")
        if (c == null) return done(null, "Access management is missing from the Bluetooth services. Rescan this device.")
        if (compact || negotiatedMtu < 89) return done(null, "Reconnect with a larger BLE packet size to manage access.")
        val envelope = runCatching { AccessProtocol.Exchange(change, profile.securityBinding, current, psk) }
            .getOrNull() ?: return done(null, "Unable to protect the access request.")
        accessCallback = done
        nonce = null
        stage = if (change.op == AccessProtocol.LIST) "access list" else "access change"
        listener.onReadyChanged(false)
        write(c, envelope.packet) {
            read(c) { response ->
                val list = runCatching { envelope.read(response) }
                // The authenticated reply confirms the change. A later disconnect
                // while fetching the next challenge must not lose the new key.
                accessCallback = null
                stage = "ready"
                readChallenge()
                val error = list.exceptionOrNull()
                done(list.getOrNull(), when (error) {
                    null -> null
                    is IllegalStateException -> error.message
                    else -> "Unable to verify the change. Refresh access before trying again."
                })
            }
        }
    }

    private fun read(c: BluetoothGattCharacteristic, onFailure: ((String) -> Unit)? = null, done: (ByteArray) -> Unit) {
        val g = gatt ?: return
        if (!stopped) queue.enqueue("read:${c.uuid}", { g.readCharacteristic(c) }, onFailure) { done(readValue) }
    }
    private fun readChallenge() {
        val c = challenge ?: return
        if (queue.contains("read:${c.uuid}")) return
        nonce = null
        listener.onReadyChanged(false)
        if (!ready) stage = "challenge"
        read(c) { value ->
            if (value.size != 16) fail("Invalid challenge length ${value.size}")
            else {
                nonce = value.copyOf()
            }
        }
    }
    fun requestFreshChallenge(): Boolean {
        if (!ready || stopped || accessCallback != null || gatt == null || challenge == null || pendingCommand != null || pskRequest != null || otaInFlight || radioCallback != null || healthCallback != null) return false
        readChallenge()
        return true
    }

    fun requestDeviceHealth(done: (DeviceHealth?, String?) -> Unit) {
        if (stopped || !ready || queue.busy || pendingCommand != null || pskRequest != null || otaInFlight || healthCallback != null || radioCallback != null) {
            done(null, "Connection is busy or recovering. Try Refresh when connected.")
            return
        }
        healthCallback = done
        val generation = ++healthGeneration
        listener.onReadyChanged(false)
        val identity = gatt?.getService(profile.serviceUuid)?.getCharacteristic(profile.identityUuid)
        fun finish(snapshot: DeviceHealth?) {
            if (generation != healthGeneration) return
            val callback = healthCallback
            healthCallback = null
            callback?.invoke(snapshot?.copy(phoneRssi = phoneRssi),
                if (snapshot == null) "Device returned incomplete health data. Try Refresh after reconnecting." else null)
            publishReady()
        }
        readPhoneRssi {
            if (generation != healthGeneration) return@readPhoneRssi
            if (gateSignalSupported) readGateSignal(generation) { rssi ->
                finish((gateFirmware ?: DeviceHealth.signalOnly(espSignalSupported = true)).copy(espRssi = rssi))
            }
            else if (!healthSupported || identity == null) finish(gateFirmware ?: DeviceHealth.signalOnly())
            else read(identity) { finish(DeviceHealth.parse(it.toString(Charsets.UTF_8))) }
        }
    }

    private fun readGateSignal(generation: Int, done: (Int?) -> Unit) {
        val signal = gatt?.getService(profile.serviceUuid)?.getCharacteristic(profile.signalUuid)
        if (signal == null) { done(null); return }
        val request = GateSignalProtocol.newRequest()
        fun poll(attempt: Int) {
            if (generation != healthGeneration || stopped) return
            read(signal) { value ->
                if (generation != healthGeneration) return@read
                val reply = GateSignalProtocol.parse(value, request)
                if (reply?.pending == true && attempt < 10)
                    later(250) { poll(attempt + 1) }
                else done(reply?.rssi)
            }
        }
        write(signal, request) { poll(0) }
    }

    // On-demand only: do not poll RSSI or add traffic while the health view is closed.
    // RSSI is an HCI request, not an ATT request; keep other work paused until it
    // finishes. A missing optional RSSI callback must not break a working link.
    private fun readPhoneRssi(done: () -> Unit) {
        phoneRssi = null
        phoneRssiRequest.request(
            start = { runCatching { gatt?.readRemoteRssi() == true }.getOrDefault(false) },
            timeout = { later(2_000, it) },
        ) { value -> phoneRssi = value; done() }
    }

    fun cancelDeviceHealth() {
        healthGeneration++; healthCallback = null; phoneRssiRequest.cancel(); publishReady()
    }

    fun updateRadioSettings(settings: RadioSettings, done: (Boolean, String) -> Unit) {
        val control = otaControl
        val current = nonce
        if (compact) return done(false, "Reconnect with a larger BLE packet size to change radio settings.")
        if (!radioSupported || control == null) { done(false, "Update the Car firmware to v2.7.0 or later first."); return }
        if (stopped || !ready || current == null || queue.busy || pendingCommand != null || pskRequest != null ||
            otaInFlight || radioCallback != null || healthCallback != null) {
            done(false, "Connection is busy or recovering. Try again when connected."); return
        }
        if (settings.txPowerDbm != null && !radioPowerSupported) {
            done(false, "Update the standalone ESP firmware to v2.8.8 for transmit power control."); return
        }
        if (settings.idleTxPowerDbm != null && !radioDualPowerSupported) {
            done(false, "Update the standalone ESP firmware to v2.8.10 for connected/recent and inactive advertising power."); return
        }
        if (!settings.valid() || negotiatedMtu < settings.minimumMtu) { done(false, "Invalid settings or BLE MTU too small; reconnect and try again."); return }
        if (!owner) return done(false, "Owner access required")
        radioCallback = done
        radioResponse = null
        radioWritePending = true
        val generation = ++radioGeneration
        nonce = null
        listener.onReadyChanged(false)
        subscribeMaintenance()
        if (radioCallback == null) return
        write(control, settings.packet(current, psk)) {
            radioWritePending = false
            radioResponse?.let { handleRadioStatus(it) }
        }
        later(8_000) { if (radioCallback != null && generation == radioGeneration) fail("Radio settings response timed out") }
    }

    private fun handleRadioStatus(value: String) {
        if (radioCallback == null || !(value == "RADIO:OK" || value.startsWith("ERR:RADIO_"))) return
        if (radioWritePending) { radioResponse = value; return }
        val callback = radioCallback
        radioCallback = null
        radioResponse = null
        radioGeneration++
        readChallenge()
        val message = when (value) {
            "RADIO:OK" -> "Radio settings saved on the ESP and applied."
            "ERR:RADIO_BUSY" -> "Wait until the firmware update and startup health check finish, then retry."
            "ERR:RADIO_SAVE" -> "ESP could not save settings; previous settings remain active."
            "ERR:RADIO_RANGE" -> "ESP rejected the interval or transmit power range."
            "ERR:RADIO_APPLY" -> "ESP could not apply transmit power; previous settings were restored."
            "ERR:RADIO_RESTORE" -> "ESP could not restore transmit power after an error. Saved settings are unchanged; reconnect and check device health."
            else -> "ESP rejected settings authentication. Reconnect and retry."
        }
        callback?.invoke(value == "RADIO:OK", message)
    }
    fun press() {
        if (!ready || nonce == null || queue.busy || recovery.pending || exchange != null ||
            pskRequest != null || otaInFlight || radioCallback != null || healthCallback != null) {
            listener.onCommandResult(false, "Not sent — connection is busy")
            return
        }
        sendCommand(KeyExchange.PRESS)
    }

    private fun sendCommand(op: Byte, recovered: ByteArray? = null) {
        val current = nonce ?: return fail("No fresh challenge")
        val c = live ?: command ?: return fail("Command characteristic missing")
        commandAt = SystemClock.elapsedRealtime()
        val request = KeyExchange(profile, op, recovered, current, psk, compact, live != null)
        // Preserve the signed ID even when reconnecting at a different MTU.
        if (op == KeyExchange.PRESS) recovery.begin(commandAt, request.receiptId)
        pushedDuringCommand = false
        exchange = request
        stage = when (op) {
            KeyExchange.PROVE -> "authenticate"
            KeyExchange.PRESS -> "press"
            else -> "check receipt"
        }
        nonce = null
        listener.onReadyChanged(false)
        val payload = request.packet()
        val done = {
            request.writeCompleted()
            finishExchange(request)
            // Compact links and Gate read the retained result immediately.
            val delay = if (receiptNotifications) 900L else 0L
            later(delay) {
                if (exchange === request) status?.let { read(it) { bytes ->
                    if (exchange === request) receiveStatus(bytes)
                } }
            }
            later(3_000) { if (exchange === request) fail("Authenticated result timed out") }
        }
        write(c, payload, done)
    }

    private fun receiveStatus(value: ByteArray) {
        val request = exchange
        if (request == null) {
            if (pskRequest != null) handleStatus(value.toString(Charsets.UTF_8))
            return
        }
        if (!request.receive(value)) return fail("Unverified device reply")
        finishExchange(request)
    }

    private fun finishExchange(request: KeyExchange) {
        if (exchange !== request) return
        val result = request.completedResult ?: return
        nonce = requireNotNull(request.nextChallenge)
        diagnostic("verified ms=" + (SystemClock.elapsedRealtime() - commandAt) +
            " sessionMs=" + (SystemClock.elapsedRealtime() - startedAt))
        exchange = null
        val proof = proofResult
        if (proof != null) {
            proofResult = null
            stop()
            proof(request.op == KeyExchange.PROVE && result == KeyExchange.PROVED)
            return
        }
        val freshConnection = !ready
        ready = true
        directFailures = 0
        retryFailures = 0
        stage = "ready"
        if (freshConnection) {
            gatt?.device?.address?.let(listener::onDeviceAddress)
            listener.onState(State.CONNECTED, if (compact) "Authenticated · Press only (small MTU)" else "Authenticated")
        }
        request.gateSnapshot?.let {
            if (freshConnection) stream = GateStream(requireNotNull(nonce), psk)
            else if (subscriptionAttempted) stream?.snapshotReceived()
            if (!pushedDuringCommand) showGateState(it)
        }
        if (request.op != KeyExchange.PROVE) {
            recovery.clear()
            diagnostic("Verified ${if (request.op == KeyExchange.QUERY) "recovered" else "direct"} press result=$result")
            val message = when (result) {
                KeyExchange.ACCEPTED -> "Pressed"
                KeyExchange.BUSY -> "Not sent — device busy"
                KeyExchange.FULL -> "Not sent — device history full"
                else -> "Unable to confirm — check the device"
            }
            listener.onCommandResult(result == KeyExchange.ACCEPTED, message)
        }
        if (stopped) return
        // Dispatch an already queued tap before optional state setup.
        publishReady()
        if (freshConnection && live == null) legacyGateState()
        if (!stopped && !subscriptionAttempted && exchange == null) {
            val c = live ?: return
            val g = gatt ?: return
            subscriptionAttempted = true
            listener.onReadyChanged(false)
            enableNotifications(g, c, ::gateStatusUnavailable) {
                // A notification can beat the descriptor callback. Never hold
                // the ATT queue while waiting, or queue behind a button press.
                val current = stream ?: return@enableNotifications
                if (current.needsSnapshot) later(500) { checkSnapshot(c, current) }
            }
        }
    }

    private fun checkSnapshot(c: BluetoothGattCharacteristic, current: GateStream) {
        if (stream !== current || !current.needsSnapshot) return
        if (!readyForRequest || exchange != null) {
            later(250) { checkSnapshot(c, current) }
            return
        }
        diagnostic("No initial gate notification, reading snapshot once")
        listener.onReadyChanged(false)
        read(c, ::gateStatusUnavailable) {
            receiveGateState(it)
            if (current.needsSnapshot) gateStatusUnavailable("Unverified initial snapshot")
        }
    }

    private fun gateStatusUnavailable(reason: String) {
        // A verified push may have arrived before a delayed descriptor or read failure.
        if (stream?.needsSnapshot != true) return
        diagnostic("Live gate status unavailable, keeping button access: $reason")
        snapshotOnly = true
        lastGateState?.let(::showGateState)
    }

    private fun showGateState(state: String) {
        lastGateState = state
        listener.onDeviceState(if (snapshotOnly) "Last known: $state" else state)
    }

    private fun receiveGateState(frame: ByteArray) {
        stream?.receive(frame)?.let {
            if (exchange != null) pushedDuringCommand = true
            snapshotOnly = false
            showGateState(it)
        }
    }

    private fun handleStatus(value: String) {
        diagnostic("Device status: ${if (value.startsWith("PSK2:")) value.substringBeforeLast(':') else value}")
        val request = pskRequest
        if (request != null) {
            val persisted = PskUpdateProtocol.verifyReceipt(request, value)
            if (persisted != null) {
                if (persisted) psk = pendingNewPsk!!
                finishPskUpdate(persisted, if (persisted) "PSK updated on phone and car" else "Car could not save the PSK; previous key remains active")
                readChallenge()
            } else if (value.startsWith("ERR:PSK_")) fail("Secure PSK update rejected; confirm the car key before retrying")
            return
        }
    }
    // Only older, read-only gate firmware needs periodic refreshes.
    private fun legacyGateState() {
        val c = deviceState ?: return
        if (readyForRequest) read(c) {
            val state = it.toString(Charsets.UTF_8)
            if (state.startsWith("ERR:")) fail("Device session requires authentication")
            else listener.onDeviceState(state)
        }
        later(1_500) { legacyGateState() }
    }
    private fun write(c: BluetoothGattCharacteristic, value: ByteArray, done: () -> Unit = {}) {
        val g = gatt ?: return fail("Bluetooth connection disappeared")
        queue.enqueue("write:${c.uuid}", {
            if (Build.VERSION.SDK_INT >= 33) {
                val result = g.writeCharacteristic(c, value, BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT)
                if (result != BluetoothStatusCodes.SUCCESS) diagnostic("Write enqueue ${c.uuid} returned $result")
                result == BluetoothStatusCodes.SUCCESS
            } else {
                @Suppress("DEPRECATION")
                run { c.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT; c.value = value; g.writeCharacteristic(c) }
            }
        }, done = done)
    }
    fun updatePsk(newPsk: String): Boolean {
        if (compact) { listener.onPskUpdateResult(false, "Reconnect with a larger BLE packet size to change the PSK."); return true }
        if (!securePskSupported) { listener.onPskUpdateResult(false, "Update the car firmware to v2.6.0 or later before changing its PSK"); return true }
        val current = nonce ?: return false
        val c = pskUpdate ?: return false
        if (!PskUpdateProtocol.validNewKey(newPsk)) { listener.onPskUpdateResult(false, PskKeyPolicy.NEW_KEY_GUIDANCE); return true }
        if (!ready || queue.busy || pendingCommand != null || pskRequest != null || otaInFlight || radioCallback != null || healthCallback != null) return false
        val request = PskUpdateProtocol.create(profile.securityBinding, current, psk, newPsk)
        if (request.payload.size > negotiatedMtu - 3) {
            listener.onPskUpdateResult(false, "BLE packet size is too small for this key; reconnect first"); return true
        }
        pskRequest = request
        pendingNewPsk = newPsk
        nonce = null
        listener.onReadyChanged(false)
        write(c, request.payload) {
            if (pskRequest === request) status?.let { read(it) { v -> handleStatus(v.toString(Charsets.UTF_8)) } }
        }
        later(8_000) { if (pskRequest === request) fail("PSK receipt timed out; confirm the car key before app-only recovery") }
        return true
    }
    private fun finishPskUpdate(success: Boolean, message: String) {
        pskRequest?.receiptKey?.fill(0)
        pskRequest = null
        pendingNewPsk = null
        listener.onPskUpdateResult(success, message)
    }
    fun startOta(image: ByteArray) {
        if (!owner) return listener.onOtaResult(false, "Owner access required")
        if (compact || negotiatedMtu < 72) return listener.onOtaResult(false, "BLE packet size is too small for OTA; reconnect first")
        val current = nonce ?: return listener.onOtaResult(false, "No fresh challenge for firmware update")
        val control = otaControl
        if (control == null || otaData == null || otaStatus == null) return listener.onOtaResult(false, "Car needs the one-time USB OTA bootstrap firmware first")
        if (image.isEmpty() || image.size > 0x1e0000) return listener.onOtaResult(false, "Firmware image size is invalid")
        if (pendingCommand != null || pskRequest != null || otaInFlight || radioCallback != null) return listener.onOtaResult(false, "Another BLE operation is running")
        otaImage = image; otaOffset = 0; otaInFlight = true; otaWaitingForReady = true
        otaStartWriteComplete = false; otaFinishing = false; otaChunkPending = false; otaResponse = null
        stage = "ota"
        nonce = null
        listener.onReadyChanged(false)
        subscribeMaintenance()
        if (!otaInFlight) return
        val generation = ++otaGeneration
        val payload = CarKeyProtocol.otaStart(image.size, MessageDigest.getInstance("SHA-256").digest(image), current, psk)
        val highPriority = gatt?.requestConnectionPriority(BluetoothGatt.CONNECTION_PRIORITY_HIGH) == true
        diagnostic("OTA start bytes=${image.size} highPriority=$highPriority")
        later(if (highPriority) 750 else 0) {
            write(control, payload) { otaStartWriteComplete = true; maybeStartOtaData() }
            later(8_000) { if (otaInFlight && generation == otaGeneration && otaWaitingForReady) fail("ESP did not confirm firmware start") }
        }
    }
    private fun handleOtaStatus(value: String) {
        diagnostic("OTA status: $value")
        handleRadioStatus(value)
        if (!otaInFlight) return
        when {
            value == "OTA:READY" -> { otaWaitingForReady = false; maybeStartOtaData() }
            value == "OTA:OK" -> {
                otaResponse = value
                if (!queue.busy && otaFinishing) finishOta(true, "Firmware updated; car ESP is restarting")
            }
            value == "ERR:OTA_PROBATION" -> fail("Car is still checking its new firmware. Wait one minute and check Device health before updating again.")
            value.startsWith("ERR:OTA_") -> fail("Car rejected firmware update ($value)")
        }
    }
    private fun maybeStartOtaData() {
        if (!otaInFlight || otaWaitingForReady || !otaStartWriteComplete || otaChunkPending || otaFinishing) return
        val image = otaImage ?: return fail("Firmware image disappeared")
        if (otaOffset >= image.size) {
            otaFinishing = true
            write(otaControl ?: return fail("OTA control missing"), byteArrayOf(0x02)) {
                if (otaResponse == "OTA:OK") finishOta(true, "Firmware updated; car ESP is restarting")
                else later(10_000) { if (otaInFlight) fail("Firmware validation response timed out") }
            }
            return
        }
        val count = minOf(508, (negotiatedMtu - 9).coerceAtLeast(14), image.size - otaOffset)
        val payload = ByteBuffer.allocate(4 + count).order(ByteOrder.LITTLE_ENDIAN).putInt(otaOffset).put(image, otaOffset, count).array()
        otaChunkPending = true
        write(otaData ?: return fail("OTA data missing"), payload) {
            otaChunkPending = false; otaOffset += count
            listener.onOtaProgress(otaOffset, image.size)
            maybeStartOtaData()
        }
    }
    private fun finishOta(success: Boolean, message: String) {
        if (!otaInFlight) return
        otaInFlight = false; otaGeneration++; otaImage = null
        gatt?.requestConnectionPriority(BluetoothGatt.CONNECTION_PRIORITY_BALANCED)
        listener.onOtaResult(success, message)
    }
    private fun requireBluetooth(): Boolean {
        val availability = BluetoothAvailability.read(context, bluetoothManager)
        if (availability == BluetoothAvailability.AVAILABLE) return true
        fail(availability.message ?: "Bluetooth is unavailable")
        return false
    }

    private fun fail(reason: String) {
        if (stopped) return
        val availability = BluetoothAvailability.read(context, bluetoothManager)
        val message = availability.message ?: reason
        val proof = proofResult
        if (proof != null) {
            proofResult = null; stop(); proof(false); return
        }
        diagnostic("BLE failure at stage=$stage: $message (direct=$attemptingDirect, ready=$ready)")
        if (stage == "connect" && availability == BluetoothAvailability.AVAILABLE && tryPressScan()) return
        // An unresolved descriptor write may still own ATT. Restart on a
        // fresh GATT before reading identity, never overlap the two operations.
        val retryWithReads = stage == "subscribe receipts"
        if (retryWithReads) skipNextSubscription = true
        if (stage == "mtu") delayMtu = true
        val wasPress = recovery.pending
        val checkResult = wasPress && reason != UPDATE_REQUIRED && availability == BluetoothAvailability.AVAILABLE &&
            recovery.query(SystemClock.elapsedRealtime()) != null
        val wasPsk = pskRequest != null
        val wasOta = otaInFlight
        if (!ready && attemptingDirect) directFailures++
        if (reason == UPDATE_REQUIRED || wasPsk || wasOta || availability != BluetoothAvailability.AVAILABLE) stopped = true
        teardown()
        listener.onReadyChanged(false)
        // A recoverable failure is one continuing connection attempt. Keep its
        // precise cause in Diagnostics rather than flashing an error on the card.
        listener.onState(if (stopped) State.DISCONNECTED else State.RETRYING, message)
        if (checkResult) {
            diagnostic("Recovering by read-only receipt query")
            listener.onCheckingReceipt()
        } else if (wasPress) {
            recovery.clear()
            listener.onCommandResult(false, "Unable to confirm — check the device")
        }
        if (wasPsk) listener.onPskUpdateResult(false, "PSK update interrupted; confirm the car key before app-only recovery")
        if (wasOta) listener.onOtaResult(false, message)
        if (!stopped) {
            if (AppPolicies.shouldOfferScanFallback(directFailures, preferDirect)) {
                preferDirect = false; reconnectAddress = profile.defaultAddress
                diagnostic("Cached attempts exhausted; switching to scan")
            }
            retryFailures = (retryFailures + 1).coerceAtMost(4)
            stage = "backoff"
            val delay = if (checkResult || retryWithReads) 400L else (1_000L shl retryFailures) + (Math.random() * 500).toLong()
            diagnostic("Retry $retryFailures scheduled in ${delay}ms; mode=${if (preferDirect) "cached address" else "scan"}")
            // A just-authenticated peer is a better first recovery target than
            // starting a fresh service scan in a multi-device household.
            val direct = preferDirect || (checkResult && retryFailures == 1 && reconnectAddress != null)
            later(delay) { start(psk, reconnectAddress, direct) }
        }
    }
    private fun teardown() {
        val readingList = stage == "access list"
        val cancelledAccess = accessCallback
        accessCallback = null
        registry = null
        maintenanceSubscribed = false
        receiptNotifications = false
        val cancelledHealth = healthCallback
        healthCallback = null
        healthGeneration++
        val cancelledRadio = radioCallback
        radioCallback = null; radioResponse = null; radioWritePending = false; radioGeneration++
        epoch++
        handler.removeCallbacksAndMessages(null)
        queue.clear()
        stopScan()
        val old = gatt
        gatt = null // Invalidate ownership before disconnect can deliver callbacks.
        runCatching { old?.disconnect() }; runCatching { old?.close() }
        challenge = null; command = null; status = null; pskUpdate = null
        compact = false
        otaControl = null; otaData = null; otaStatus = null; deviceState = null
        live = null; stream = null; subscriptionAttempted = false
        snapshotOnly = false; lastGateState = null
        exchange = null
        phoneRssi = null; phoneRssiRequest.reset()
        nonce = null; ready = false; securePskSupported = false; healthSupported = false; gateSignalSupported = false; gateFirmware = null; radioSupported = false; radioPowerSupported = false; radioDualPowerSupported = false
        pskRequest?.receiptKey?.fill(0); pskRequest = null; pendingNewPsk = null
        otaImage = null; otaInFlight = false; otaChunkPending = false; otaResponse = null; otaGeneration++
        negotiatedMtu = 23; stage = "idle"
        cancelledAccess?.invoke(null, if (readingList) "Connection lost while reading. Refresh to try again."
            else "Connection lost before confirmation. Refresh before trying again. If a new key was saved but never shown, revoke it and add the device again.")
        cancelledHealth?.invoke(null, "Connection closed before health data arrived. Tap Refresh to retry.")
        cancelledRadio?.invoke(false, "No confirmation: settings may have changed. Reopen Device health to read the ESP's current values before retrying.")
    }
}
