using Toybox.BluetoothLowEnergy as Ble;
using Toybox.Cryptography;
using Toybox.System;
using Toybox.Application;
using Toybox.WatchUi;
using Toybox.Lang;
using Toybox.Timer;
using Toybox.StringUtil;

enum { STATE_IDLE, STATE_SCANNING, STATE_CONNECTING, STATE_CONNECTED,
       STATE_READING_CHALLENGE, STATE_SENDING_COMMAND, STATE_WAITING_STATUS, STATE_ERROR }

// Validate before scanning. Never show or log a saved credential.
function watchKeyIssue(key) {
    if (!(key instanceof Lang.String) || key.length() == 0 || key.equals("SET_IN_CONNECT_IQ")) {
        return "No watch key";
    }
    if (key.length() < 2 || !key.substring(0,2).equals("RK")) { return "Wrong key type"; }
    if (key.length() != 37) { return "Wrong length"; }
    if (!key.substring(4,5).equals("-")) { return "Invalid key"; }
    for (var i = 2; i < 37; i++) {
        if (i == 4) { continue; }
        var chars = i < 4 ? "0123456789" : "0123456789abcdef";
        if (chars.find(key.substring(i,i+1)) == null) { return "Invalid key"; }
    }
    var slot = key.substring(2,4).toNumber();
    if (slot < 1 || slot > 16) { return "Invalid slot"; }
    return null;
}

// One command write followed by a retained receipt read on either controller.
class BleHandler extends Ble.BleDelegate {
    var _device = null;
    var _live = null;
    var _streamSeed = null;
    var _serial = 0;
    var _pressSerial = 0;
    var _subscribed = false;
    var _syncing = false;
    var _gateLabel = null;
    function gateLabel() { return isConnected() ? _gateLabel : null; }
    private function commandUuid() {
        return _live == null ? CarKeyProfile.COMMAND_CHAR_UUID : CarKeyProfile.LIVE_UUID;
    }
    private function clearLive() {
        _live = null; _streamSeed = null; _subscribed = false; _syncing = false; _gateLabel = null;
    }
    var _state = STATE_IDLE;
    var _statusText = "Ready";
    var _registered = false;
    var _registering = false;
    var _stopped = true;
    var _authenticated = false;
    var _hasPendingPress = false;
    var _pendingCommand = null;
    var _retries = 0;
    // Scan, connect, ATT, delayed reads and reconnect are mutually exclusive.
    // Leave two independent timers for user inactivity and press deadlines.
    var _phaseTimer;
    var _windowTimer;
    var _intentTimer;
    var _principal = 0;
    var _watchKey = null;
    var _keyIssue = null;
    var _requestId = null;
    var _nonce = null;
    var _checking = false;
    var _sentAt = 0;
    var _uncertainOutcome = false;
    var _queuedAt = 0;
    var _phaseStarted = 0;

    function initialize() {
        BleDelegate.initialize();
        _phaseTimer = new Timer.Timer();
        _windowTimer = new Timer.Timer();
        _intentTimer = new Timer.Timer();
    }
    function getStatusText() { return _statusText; }
    function getState() { return _state; }
    function hasPendingPress() { return _hasPendingPress; }
    function isConnected() { return !_stopped && _authenticated && _device != null && _device.isConnected(); }
    function getKeyIssue() { return _keyIssue; }
    private function show(text) { _statusText = text; WatchUi.requestUpdate(); }
    function startConnectionWindow() {
        recordInteraction();
        // Keep the slot and HMAC key from the same settings snapshot.
        var key = Application.Properties.getValue("psk");
        _keyIssue = watchKeyIssue(key);
        if (_keyIssue != null) {
            _watchKey = null;
            _principal = 0;
            _stopped = true;
            _state = STATE_ERROR;
            show(_keyIssue);
            return;
        }
        _watchKey = key;
        _principal = key.substring(2,4).toNumber();
        _stopped = false;
        if (_registered) { startScan(); return; }
        show("Preparing BLE");
        if (_registering) { return; }
        _registering = true;
        try {
            Ble.setDelegate(self);
            Ble.registerProfile(CarKeyProfile.getProfileDef());
        } catch (e) {
            _registering = false;
            _state = STATE_ERROR;
            show("BLE unavailable");
        }
    }
    function applySettings() { disconnect(); startConnectionWindow(); }
    function cleanup() {
        _stopped = true;
        _watchKey = null;
        clearLive();
        _phaseTimer.stop(); _windowTimer.stop();
        _intentTimer.stop(); _requestId = null; _checking = false; _nonce = null;
        stopScan();
        _pendingCommand = null; _hasPendingPress = false;
        // Retain a healthy cached pairing, but discard one with unfinished ATT work.
        if (_state == STATE_READING_CHALLENGE || _state == STATE_SENDING_COMMAND || _state == STATE_WAITING_STATUS) { releaseDevice(); }
        _authenticated = false;
    }
    function disconnect() { cleanup(); releaseDevice(); _state = STATE_IDLE; show("Disconnected"); }
    function forceUnpair() {
        if (_watchKey == null || _checking || isSending()) { return; }
        disconnect();
        try {
            var devices = [];
            var iterator = Ble.getPairedDevices();
            for (var d = iterator.next(); d != null; d = iterator.next()) {
                if (!(d instanceof Ble.Device)) { continue; }
                if (d.getService(CarKeyProfile.SERVICE_UUID) != null) { devices.add(d); }
            }
            for (var i = 0; i < devices.size(); i++) { Ble.unpairDevice(devices[i]); }
        } catch (e) { System.println("Pairing cleanup: " + e.getErrorMessage()); }
        startConnectionWindow();
    }
    private function releaseDevice() {
        var old = _device;
        _device = null; // Invalidate before unpair emits a disconnect callback.
        if (old != null) { try { Ble.unpairDevice(old); } catch (e) { System.println("Unpair: " + e.getErrorMessage()); } }
    }
    private function owns(device) { return !_stopped && _device != null && _device.equals(device); }
    private function ownsCharacteristic(c) { return owns(c.getService().getDevice()); }
    private function stopScan() { if (!_registered) { return; } try { Ble.setScanState(Ble.SCAN_STATE_OFF); } catch (e) {} }
    private function startScan() {
        if (_stopped || !_registered || _state == STATE_SCANNING || _state == STATE_CONNECTING) { return; }
        _phaseTimer.stop();
        // Reuse a live pairing on a clean app launch, then authenticate it again.
        if (_device != null && _device.isConnected()) {
            _state = STATE_CONNECTING;
            onConnectedStateChanged(_device, Ble.CONNECTION_STATE_CONNECTED);
            return;
        }
        if (_retries == 0 && _device == null) {
            try {
                var paired = Ble.getPairedDevices();
                for (var d = paired.next(); d != null; d = paired.next()) {
                    if (!(d instanceof Ble.Device)) { continue; }
                    if (d.isConnected() && d.getService(CarKeyProfile.SERVICE_UUID) != null) {
                        _device = d;
                        _state = STATE_CONNECTING;
                        onConnectedStateChanged(d, Ble.CONNECTION_STATE_CONNECTED);
                        return;
                    }
                }
            } catch (e) { System.println("Cached pairing: " + e.getErrorMessage()); }
        }
        _state = STATE_SCANNING;
        _phaseStarted = System.getTimer();
        show("Scanning");
        try {
            Ble.setScanState(Ble.SCAN_STATE_SCANNING);
            _phaseTimer.start(method(:onConnectionTimeout), 10000, false);
        } catch (e) { recover("Scan failed", true); }
    }
    function onProfileRegister(uuid, status) {
        if (!uuid.equals(CarKeyProfile.SERVICE_UUID)) { return; }
        _registering = false;
        _registered = status == Ble.STATUS_SUCCESS;
        if (_registered && !_stopped) { startScan(); }
        else if (!_registered && !_stopped) { _state = STATE_ERROR; show("BLE unavailable"); }
    }
    function onScanStateChanged(scanState, status) {
        if (!_stopped && _state == STATE_SCANNING && (status != Ble.STATUS_SUCCESS || scanState == Ble.SCAN_STATE_OFF)) { recover("Scan interrupted", true); }
    }
    function onScanResults(results as Ble.Iterator) as Void {
        if (_stopped || _state != STATE_SCANNING) { return; }
        for (var result = results.next(); result != null; result = results.next()) {
            if (!(result instanceof Ble.ScanResult)) { continue; }
            var match = false;
            var uuids = result.getServiceUuids();
            if (uuids != null) {
                for (var uuid = uuids.next(); uuid != null; uuid = uuids.next()) {
                    if (uuid.equals(CarKeyProfile.SERVICE_UUID)) { match = true; break; }
                }
            }
            var name = result.getDeviceName();
            if (!match && !(name != null && name.equals(CarKeyProfile.DEVICE_NAME))) { continue; }
            _state = STATE_CONNECTING; // Before stopping scan: ignore its OFF callback.
            System.println("BLE scan ms=" + (System.getTimer() - _phaseStarted));
            _phaseStarted = System.getTimer();
            stopScan();
            _phaseTimer.stop();
            show("Connecting");
            try {
                _device = Ble.pairDevice(result);
                if (_device == null) { recover("Pairing unavailable", true); return; }
                _phaseTimer.start(method(:onConnectionTimeout), 12000, false);
            } catch (e) { recover("Pairing failed", true); }
            return;
        }
    }
    function onConnectedStateChanged(device, state) {
        if (!owns(device)) { return; }
        if (state != Ble.CONNECTION_STATE_CONNECTED) { recover("Disconnected", _pendingCommand == null || _pendingCommand == CarKeyProfile.CMD_AUTH_ONLY); return; }
        if (_state != STATE_CONNECTING && _state != STATE_IDLE) { return; }
        _phaseTimer.stop();
        System.println("BLE connect ms=" + (System.getTimer() - _phaseStarted));
        _phaseStarted = System.getTimer();
        _state = STATE_CONNECTED; _authenticated = false;
        clearLive();
        if (CarKeyProfile.LIVE_UUID != null) { _live = characteristic(CarKeyProfile.LIVE_UUID); }
        show("Authenticating");
        beginAuthentication();
    }
    private function characteristic(uuid) {
        if (_device == null) { return null; }
        var service = _device.getService(CarKeyProfile.SERVICE_UUID);
        return service == null ? null : service.getCharacteristic(uuid);
    }
    function isChecking() { return _checking; }
    function isSending() { return _pendingCommand == CarKeyProfile.CMD_PRESS; }
    function uncertain() { return _uncertainOutcome; }
    function secondsLeft() {
        var left = 10000 - (System.getTimer() - _queuedAt);
        return left > 0 ? (left + 999) / 1000 : 0;
    }
    private function beginAuthentication() {
        if (_checking && System.getTimer() - _sentAt >= 18000) { endCheck(); }
        if (_checking) {
            _pendingCommand = CarKeyProfile.CMD_QUERY;
            show("Checking result");
        } else {
            // Compact setup has an independent client challenge. Never
            // accept a controller proof based on its challenge alone.
            var fresh = Cryptography.randomBytes(7);
            _requestId = new [16]b;
            _requestId[0] = _principal;
            for (var i = 0; i < 7; i++) { _requestId[i+1] = fresh[i]; }
            _pendingCommand = CarKeyProfile.CMD_AUTH_ONLY;
        }
        readChallenge();
    }
    function sendPress() {
        recordInteraction();
        if (_checking || isSending()) { return; }
        if (_watchKey == null) { return; }
        if (_hasPendingPress) {
            _hasPendingPress = false; _intentTimer.stop(); show("Canceled"); return;
        }
        _uncertainOutcome = false;
        _queuedAt = System.getTimer();
        _hasPendingPress = true;
        _intentTimer.stop();
        _intentTimer.start(method(:onIntentTick), 1000, true);
        dispatchPress();
    }
    private function endCheck() {
        _checking = false; _uncertainOutcome = true; _intentTimer.stop();
        show("Unable to confirm"); vibrateFailure();
    }
    function onIntentTick() as Void {
        if (_checking) {
            if (System.getTimer() - _sentAt >= 18000) {
                var inFlight = _pendingCommand == CarKeyProfile.CMD_QUERY;
                endCheck();
                if (inFlight) { recover("Query expired", false); }
            }
        } else if (_hasPendingPress) {
            if (secondsLeft() == 0) {
                _hasPendingPress = false; _intentTimer.stop(); show("Not sent"); vibrateFailure();
            } else { WatchUi.requestUpdate(); }
        } else { _intentTimer.stop(); }
    }
    private function dispatchPress() {
        if (!_hasPendingPress || _checking || _syncing) { return; }
        if (secondsLeft() == 0) { onIntentTick(); return; }
        if (_pendingCommand != null) { show("Press queued"); return; }
        if (!isConnected()) {
            if (_stopped || _state == STATE_IDLE || _state == STATE_ERROR) { _state = STATE_IDLE; startConnectionWindow(); }
            show("Press queued");
            return;
        }
        _hasPendingPress = false; _intentTimer.stop();
        // Only use the nonce from a verified receipt. Keep this exact ID if
        // we need to QUERY over a new connection after a lost response.
        if (_nonce == null) { recover("Not sent", false); return; }
        _requestId = new [16]b;
        _requestId[0] = _principal;
        for (var i = 1; i < 16; i++) { _requestId[i] = _nonce[i]; }
        _pressSerial = _serial;
        _sentAt = System.getTimer();
        _pendingCommand = CarKeyProfile.CMD_PRESS;
        show("Sending");
        sendCommand(_nonce);
    }
    private function readChallenge() {
        _nonce = null;
        _state = STATE_READING_CHALLENGE;
        armOperation();
        try {
            var c = characteristic(CarKeyProfile.CHALLENGE_CHAR_UUID);
            if (c == null) { recover("Service cache reset", false); return; }
            c.requestRead();
        } catch (e) { recover("Challenge read failed", false); }
    }
    function onCharacteristicRead(c, status, value) {
        if (!ownsCharacteristic(c)) { return; }
        var uuid = c.getUuid();
        if (_syncing && _live != null && uuid.equals(CarKeyProfile.LIVE_UUID)) {
            if (status == Ble.STATUS_SUCCESS) { receiveGate(value); }
            finishSync();
            return;
        }
        if (uuid.equals(CarKeyProfile.CHALLENGE_CHAR_UUID) && _state == STATE_READING_CHALLENGE) {
            if (status != Ble.STATUS_SUCCESS || !(value instanceof Lang.ByteArray) || value.size() != 16) { recover("Invalid challenge", false); return; }
            _phaseTimer.stop();
            sendCommand(value);
        } else if (uuid.equals(CarKeyProfile.STATUS_CHAR_UUID) && _state == STATE_WAITING_STATUS) {
            if (status != Ble.STATUS_SUCCESS) { recover("Status read failed", false); return; }
            finishStatus(value);
        }
    }
    private function utf8(text) {
        return StringUtil.convertEncodedString(text, {:fromRepresentation => StringUtil.REPRESENTATION_STRING_PLAIN_TEXT,
            :toRepresentation => StringUtil.REPRESENTATION_BYTE_ARRAY, :encoding => StringUtil.CHAR_ENCODING_UTF8});
    }
    private function digest(reply, result) {
        var hmac = new Cryptography.HashBasedMessageAuthenticationCode({:algorithm => Cryptography.HASH_SHA256,
            :key => utf8(_watchKey)});
        hmac.update(utf8(reply ? "BLEKEY-V3-ACK" : "BLEKEY-V3")); hmac.update([0]b);
        hmac.update(utf8(_live == null ? CarKeyProfile.BINDING : "gate-live")); hmac.update([0, _pendingCommand]b);
        hmac.update(_requestId); hmac.update(_nonce);
        if (reply) { hmac.update([result]b); }
        return hmac.digest();
    }
    private function sendCommand(nonce) {
        try {
            _nonce = nonce;
            var tag = digest(false, 0);
            var c = characteristic(commandUuid());
            if (c == null) { recover("Service cache reset", false); return; }
            var frame;
            var offset;
            if (_pendingCommand == CarKeyProfile.CMD_AUTH_ONLY) {
                frame = new [20]b;
                frame[0] = 0xa0 | (_principal - 1);
                for (var i = 1; i <= 7; i++) { frame[i] = _requestId[i]; }
                offset = 8;
            } else if (_pendingCommand == CarKeyProfile.CMD_QUERY) {
                // The hint finds the receipt, but the MAC covers the entire
                // original ID and the new connection's challenge.
                frame = new [20]b;
                frame[0] = 0xb0 | (_principal - 1);
                var start = 1 + nonce[0] % 13;
                for (var j = 0; j < 3; j++) { frame[1+j] = _requestId[start+j]; }
                offset = 4;
            } else if (_pendingCommand == CarKeyProfile.CMD_PRESS) {
                frame = new [18]b;
                frame[0] = 0x34; frame[1] = _principal;
                offset = 2;
            } else { recover("No command", false); return; }
            for (var k = offset; k < frame.size(); k++) { frame[k] = tag[k-offset]; }
            _state = STATE_SENDING_COMMAND;
            armOperation();
            c.requestWrite(frame, {:writeType => Ble.WRITE_TYPE_WITH_RESPONSE});
        } catch (e) { System.println("Command: " + e.getErrorMessage()); recover("Command failed", false); }
    }
    function onCharacteristicWrite(c, status) {
        if (!ownsCharacteristic(c) || _state != STATE_SENDING_COMMAND ||
            !c.getUuid().equals(commandUuid())) { return; }
        if (status != Ble.STATUS_SUCCESS) { recover("Write failed", false); return; }
        _state = STATE_WAITING_STATUS;
        var receipt = characteristic(CarKeyProfile.STATUS_CHAR_UUID);
        if (receipt == null) { recover("Status unavailable", false); return; }
        armOperation();
        try { receipt.requestRead(); } catch (e) { recover("Status read failed", false); }
    }
    private function finishStatus(value) {
        if (_pendingCommand == null) { return; }
        if (!(value instanceof Lang.ByteArray) || value.size() != 19 ||
            value[0] != 0xd3 || value[1] != _pendingCommand) { recover("Invalid reply", false); return; }
        var result = value[2];
        var expected = digest(true, result);
        var difference = 0;
        for (var i = 0; i < 16; i++) { difference |= expected[i] ^ value[3+i]; }
        var gate = result >> 4;
        if (_live != null) { result = result & 15; }
        var auth = _pendingCommand == CarKeyProfile.CMD_AUTH_ONLY;
        if (difference != 0 || gate > 7 || (auth && result != 6)) { recover("Unverified reply", false); return; }
        _phaseTimer.stop();
        _pendingCommand = null;
        _requestId = null;
        _nonce = new [16]b;
        for (var j = 0; j < 16; j++) { _nonce[j] = expected[16+j]; }
        if (_live != null) {
            if (_streamSeed == null) {
                _streamSeed = _nonce;
                _serial = 0;
                setGate(gate);
            } else if (_serial == _pressSerial) {
                setGate(gate);
            }
        }
        if (auth) { System.println("BLE auth ms=" + (System.getTimer() - _phaseStarted)); }
        else { System.println("BLE confirmed ms=" + (System.getTimer() - _sentAt)); }
        _state = STATE_CONNECTED; _authenticated = true; _retries = 0;
        if (auth) {
            show(_uncertainOutcome ? "Unable to confirm" : "Ready");
            vibrateConnected();
            if (_hasPendingPress) { dispatchPress(); }
        } else {
            _checking = false; _intentTimer.stop();
            _uncertainOutcome = result != 2 && result != 3 && result != 5;
            if (result == 2) { show("Press accepted"); vibrateSuccess(); }
            else { show(_uncertainOutcome ? "Unable to confirm" : "Busy / not sent"); vibrateFailure(); }
        }
        if (_live != null && !_subscribed && _pendingCommand == null && isConnected()) {
            _subscribed = true;
            try {
                var descriptor = _live.getDescriptor(Ble.cccdUuid());
                if (descriptor != null) {
                    _syncing = true;
                    armOperation();
                    descriptor.requestWrite([1,0]b);
                }
            } catch(e) { finishSync(); }
        }
    }
    private function setGate(code) {
        _gateLabel = ["Unknown","Closed","Open","Opening","Closing","Override","No mains","Low battery"][code];
        WatchUi.requestUpdate();
    }
    private function finishSync() {
        _phaseTimer.stop();
        _syncing = false;
        if (_hasPendingPress) { dispatchPress(); }
    }
    function onDescriptorWrite(d, status) {
        if (!_syncing || _live == null || !ownsCharacteristic(d.getCharacteristic())) { return; }
        finishSync();
        // A queued press gets the timer and a newer snapshot in its receipt.
        // Waiting for the first push never occupies an ATT operation.
        if (status == Ble.STATUS_SUCCESS && needsSnapshot() && isConnected()) {
            _phaseTimer.start(method(:onSnapshotTimeout), 500, false);
        }
    }
    function needsSnapshot() {
        return _streamSeed != null && _serial == 0 && !_syncing &&
            _pendingCommand == null && !_hasPendingPress && !_checking;
    }
    function onSnapshotTimeout() as Void {
        if (!needsSnapshot() || _live == null || !isConnected()) { return; }
        _syncing = true;
        armOperation();
        try { _live.requestRead(); } catch(e) { finishSync(); }
    }
    function onCharacteristicChanged(c, value) {
        if (_live != null && ownsCharacteristic(c) && c.getUuid().equals(CarKeyProfile.LIVE_UUID)) {
            receiveGate(value);
        }
    }
    private function streamMac(frame, mode) {
        var mac = new Cryptography.HashBasedMessageAuthenticationCode({:algorithm => Cryptography.HASH_SHA256,
            :key => utf8(_watchKey)});
        mac.update([71,65,84,69,45,86,51,mode]b); // GATE-V3
        mac.update(_streamSeed);
        mac.update([frame[0],frame[1],frame[2]]b);
        if (mode == 1) { mac.update([frame[3]]b); }
        return mac.digest();
    }
    function receiveGate(frame) {
        if (_streamSeed == null || !(frame instanceof Lang.ByteArray) || frame.size() != 20) { return; }
        var serial = (frame[0] << 16) | (frame[1] << 8) | frame[2];
        if (serial <= _serial) { return; }
        var tag = streamMac(frame, 1);
        var diff = 0;
        for (var i=0; i<16; i++) { diff |= frame[4+i] ^ tag[i]; }
        if (diff != 0) { return; }
        var code = frame[3] ^ streamMac(frame, 0)[0];
        if (code > 7) { return; }
        _serial = serial;
        setGate(code);
    }
    private function armOperation() { _phaseTimer.stop(); _phaseTimer.start(method(:onOperationTimeout), 5000, false); }
    function onOperationTimeout() as Void {
        if (_syncing) { finishSync(); return; }
        if (!_stopped && (_pendingCommand != null || (_state == STATE_CONNECTED && !_authenticated))) { recover("No confirmation", false); }
    }
    function onConnectionTimeout() as Void {
        if (!_stopped && (_state == STATE_SCANNING || _state == STATE_CONNECTING)) { recover("Connection timed out", true); }
    }
    // An explicit tap already stops the retry timer and scans immediately.
    // Only unattended retries slow down, within the original inactivity window.
    function retryDelay() {
        if (_checking && _retries == 1) { return 400; }
        if (_retries < 3 || _hasPendingPress) { return 1500; }
        if (_checking || _retries == 3) { return 3000; }
        if (_retries == 4) { return 6000; }
        if (_retries == 5) { return 12000; }
        return 20000;
    }
    function onReconnectTimer() as Void { if (!_stopped && _state == STATE_IDLE) { startScan(); } }
    function recordInteraction() {
        _windowTimer.stop();
        _windowTimer.start(method(:onWindowTimeout), 120000, false);
    }
    function onWindowTimeout() as Void {
        // Only user interaction resets this deadline, never BLE callbacks.
        disconnect();
        System.exit();
    }
    private function recover(message, preserveQueued) {
        if (_stopped) { return; }
        var wasReady = _authenticated;
        clearLive();
        var uncertainPress = _pendingCommand == CarKeyProfile.CMD_PRESS;
        System.println("BLE recovery: state=" + _state + " " + message);
        _nonce = null;
        _state = STATE_IDLE; // Invalidate state before stop/unpair callbacks.
        _phaseTimer.stop();
        stopScan(); releaseDevice();
        _authenticated = false;
        _pendingCommand = null;
        if (!preserveQueued || uncertainPress) { _hasPendingPress = false; }
        if (uncertainPress) {
            // Preserve only the query ID. No reconnect ever reconstructs PRESS.
            _checking = true;
            _intentTimer.stop(); _intentTimer.start(method(:onIntentTick), 1000, true);
        } else if (!_hasPendingPress && !_checking) { _intentTimer.stop(); }
        if (wasReady) { vibrateDisconnected(); }
        show(_uncertainOutcome ? "Unable to confirm" : message);
        _retries++;
        var delay = retryDelay();
        System.println("BLE retry ms=" + delay);
        _phaseTimer.start(method(:onReconnectTimer), delay, false);
    }
    private function vibrateConnected() { vibratePattern([new Toybox.Attention.VibeProfile(100, 80)]); }
    private function vibrateDisconnected() { vibratePattern([new Toybox.Attention.VibeProfile(100, 80), new Toybox.Attention.VibeProfile(0, 60), new Toybox.Attention.VibeProfile(100, 80)]); }
    private function vibrateSuccess() { vibratePattern([new Toybox.Attention.VibeProfile(100, 200)]); }
    private function vibrateFailure() { vibratePattern([new Toybox.Attention.VibeProfile(100, 220), new Toybox.Attention.VibeProfile(0, 140), new Toybox.Attention.VibeProfile(100, 220)]); }
    private function vibratePattern(pattern) { if (Toybox.Attention has :vibrate) { Toybox.Attention.vibrate(pattern); } }
}
