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

// Shared recovery state machine for Car notifications and Gate read responses.
class BleHandler extends Ble.BleDelegate {
    var _device = null;
    var _state = STATE_IDLE;
    var _statusText = "Ready";
    var _registered = false;
    var _stopped = true;
    var _authenticated = false;
    var _subscribing = false;
    var _hasPendingPress = false;
    var _pendingCommand = null;
    var _part2 = null;
    var _writeStage = 0;
    var _earlyStatus = null;
    var _readingStatus = false;
    var _retries = 0;
    // Scan, connect, ATT, delayed reads and reconnect are mutually exclusive.
    // Leave two independent timers for user inactivity and press deadlines.
    var _phaseTimer;
    var _windowTimer;
    var _intentTimer;
    var _principal = 0;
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
        Ble.setDelegate(self);
        try { Ble.registerProfile(CarKeyProfile.getProfileDef()); }
        catch (e) { System.println("Profile registration: " + e.getErrorMessage()); }
    }
    function getStatusText() { return _statusText; }
    function getState() { return _state; }
    function hasPendingPress() { return _hasPendingPress; }
    function isConnected() { return !_stopped && _authenticated && _device != null && _device.isConnected(); }
    private function configured() {
        var key = Application.Properties.getValue("psk");
        // A watch must never be configured with an owner credential.
        if (!(key instanceof Lang.String) || key.length() != 37 || !key.substring(0,2).equals("RK")
            || !key.substring(4,5).equals("-")) { return false; }
        for (var i = 2; i < 37; i++) {
            if (i == 4) { continue; }
            var chars = i < 4 ? "0123456789" : "0123456789abcdef";
            if (chars.find(key.substring(i,i+1)) == null) { return false; }
        }
        _principal = key.substring(2,4).toNumber();
        return _principal >= 1 && _principal <= 16;
    }
    private function show(text) { _statusText = text; WatchUi.requestUpdate(); }
    function startConnectionWindow() {
        recordInteraction();
        if (!configured()) { _stopped = true; _state = STATE_ERROR; show("Set watch key in Connect IQ"); return; }
        _stopped = false;
        if (_registered) { startScan(); } else { show("Preparing Bluetooth..."); }
    }
    function applySettings() { disconnect(); startConnectionWindow(); }
    function cleanup() {
        _stopped = true;
        _phaseTimer.stop(); _windowTimer.stop();
        _intentTimer.stop(); _requestId = null; _checking = false; _nonce = null;
        stopScan();
        _pendingCommand = null; _part2 = null; _earlyStatus = null; _hasPendingPress = false;
        // Retain a healthy cached pairing, but discard one with unfinished ATT work.
        if (_subscribing || _state == STATE_READING_CHALLENGE || _state == STATE_SENDING_COMMAND || _state == STATE_WAITING_STATUS) { releaseDevice(); }
        _subscribing = false; _authenticated = false;
    }
    function disconnect() { cleanup(); releaseDevice(); _state = STATE_IDLE; show("Disconnected"); }
    function forceUnpair() {
        if (_checking || isSending()) { return; }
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
    private function stopScan() { try { Ble.setScanState(Ble.SCAN_STATE_OFF); } catch (e) {} }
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
        _registered = status == Ble.STATUS_SUCCESS;
        if (_registered && !_stopped) { startScan(); }
        else if (!_registered) { _state = STATE_ERROR; show("Bluetooth unavailable"); }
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
        show("Authenticating");
        if (CarKeyProfile.READ_STATUS) { beginAuthentication(); }
        else {
            _subscribing = true;
            armOperation();
            try {
                var c = characteristic(CarKeyProfile.STATUS_CHAR_UUID);
                var d = c == null ? null : c.getDescriptor(CarKeyProfile.CCCD_UUID);
                if (d == null) { recover("Service cache reset", true); return; }
                d.requestWrite([1, 0]b);
            } catch (e) { recover("Subscription failed", true); }
        }
    }
    private function characteristic(uuid) {
        if (_device == null) { return null; }
        var service = _device.getService(CarKeyProfile.SERVICE_UUID);
        return service == null ? null : service.getCharacteristic(uuid);
    }
    function onDescriptorWrite(desc, status) {
        if (!_subscribing || !ownsCharacteristic(desc.getCharacteristic())) { return; }
        _phaseTimer.stop(); _subscribing = false;
        if (status != Ble.STATUS_SUCCESS) { recover("Subscription failed", true); return; }
        beginAuthentication();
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
            _requestId = newRequestId();
            _pendingCommand = CarKeyProfile.CMD_AUTH_ONLY;
        }
        readChallenge();
    }
    private function newRequestId() {
        var request = Cryptography.randomBytes(16);
        request[0] = _principal;
        return request;
    }
    function sendPress() {
        recordInteraction();
        if (_checking || isSending()) { return; }
        if (!configured()) { show("Set watch key"); return; }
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
        if (!_hasPendingPress || _checking) { return; }
        if (secondsLeft() == 0) { onIntentTick(); return; }
        if (_pendingCommand != null || _subscribing) { show("Press queued"); return; }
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
        _sentAt = System.getTimer();
        _pendingCommand = CarKeyProfile.CMD_PRESS;
        show("Sending");
        sendCommand(_nonce);
    }
    private function readChallenge() {
        _nonce = null;
        _state = STATE_READING_CHALLENGE;
        _writeStage = 0; _earlyStatus = null;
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
        if (uuid.equals(CarKeyProfile.CHALLENGE_CHAR_UUID) && _state == STATE_READING_CHALLENGE) {
            if (status != Ble.STATUS_SUCCESS || !(value instanceof Lang.ByteArray) || value.size() != 16) { recover("Invalid challenge", false); return; }
            _phaseTimer.stop();
            sendCommand(value);
        } else if (_readingStatus && uuid.equals(CarKeyProfile.STATUS_CHAR_UUID) && _state == STATE_WAITING_STATUS) {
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
            :key => utf8(Application.Properties.getValue("psk"))});
        hmac.update(utf8(reply ? "BLEKEY-V3-ACK" : "BLEKEY-V3")); hmac.update([0]b);
        hmac.update(utf8(CarKeyProfile.BINDING)); hmac.update([0, _pendingCommand]b);
        hmac.update(_requestId); hmac.update(_nonce);
        if (reply) { hmac.update([result]b); }
        return hmac.digest();
    }
    private function sendCommand(nonce) {
        try {
            _nonce = nonce;
            var tag = digest(false, 0);
            var compact = _pendingCommand == CarKeyProfile.CMD_PRESS;
            var c = characteristic(compact ? CarKeyProfile.COMMAND_CHAR_UUID : CarKeyProfile.COMMAND_PT1_CHAR_UUID);
            if (c == null) { recover("Service cache reset", false); return; }
            var first;
            if (compact) {
                first = new [18]b;
                first[0] = 0x34; first[1] = _principal;
                for (var j = 0; j < 16; j++) { first[2 + j] = tag[j]; }
            } else {
                first = new [17]b; _part2 = new [16]b;
                first[0] = _pendingCommand;
                for (var i = 0; i < 16; i++) { first[i + 1] = _requestId[i]; _part2[i] = tag[i]; }
            }
            _state = STATE_SENDING_COMMAND; _writeStage = compact ? 2 : 1;
            armOperation();
            c.requestWrite(first, {:writeType => Ble.WRITE_TYPE_WITH_RESPONSE});
        } catch (e) { System.println("Command: " + e.getErrorMessage()); recover("Command failed", false); }
    }
    function onCharacteristicWrite(c, status) {
        if (!ownsCharacteristic(c) || _state != STATE_SENDING_COMMAND) { return; }
        var uuid = c.getUuid();
        if (_writeStage == 1 && uuid.equals(CarKeyProfile.COMMAND_PT1_CHAR_UUID)) {
            if (status != Ble.STATUS_SUCCESS || _part2 == null) { recover("Write failed", false); return; }
            var second = characteristic(CarKeyProfile.COMMAND_PT2_CHAR_UUID);
            if (second == null) { recover("Service cache reset", false); return; }
            _writeStage = 2;
            armOperation();
            try { second.requestWrite(_part2, {:writeType => Ble.WRITE_TYPE_WITH_RESPONSE}); }
            catch (e) { recover("Write failed", false); }
        } else if (_writeStage == 2 && uuid.equals(isSending() ? CarKeyProfile.COMMAND_CHAR_UUID : CarKeyProfile.COMMAND_PT2_CHAR_UUID)) {
            if (status != Ble.STATUS_SUCCESS) { recover("Write failed", false); return; }
            _part2 = null; _writeStage = 0; _state = STATE_WAITING_STATUS; _readingStatus = false;
            _phaseTimer.stop();
            if (_earlyStatus != null) { var early = _earlyStatus; _earlyStatus = null; finishStatus(early); }
            else if (CarKeyProfile.READ_STATUS) { readStatus(); }
            // Missing car notification? Read the retained receipt once on
            // this link before resorting to a reconnect and QUERY.
            else { _phaseTimer.start(method(:readStatus), 900, false); }
        }
    }
    function readStatus() as Void {
        if (_stopped || _state != STATE_WAITING_STATUS || _readingStatus) { return; }
        _readingStatus = true;
        var c = characteristic(CarKeyProfile.STATUS_CHAR_UUID);
        if (c == null) { recover("Status unavailable", false); return; }
        armOperation();
        try { c.requestRead(); } catch (e) { recover("Status read failed", false); }
    }
    function onCharacteristicChanged(c, value) {
        if (CarKeyProfile.READ_STATUS || !ownsCharacteristic(c) || !c.getUuid().equals(CarKeyProfile.STATUS_CHAR_UUID)) { return; }
        if (_state == STATE_SENDING_COMMAND && _writeStage == 2) { _earlyStatus = value; }
        // Wait for the outstanding ATT read to complete before dispatching
        // any queued press. Both paths authenticate the same receipt.
        else if (_state == STATE_WAITING_STATUS && !_readingStatus) { finishStatus(value); }
    }
    private function finishStatus(value) {
        if (_pendingCommand == null) { return; }
        if (!(value instanceof Lang.ByteArray) || value.size() != 19 ||
            value[0] != 0xd3 || value[1] != _pendingCommand) { recover("Invalid reply", false); return; }
        var result = value[2];
        var expected = digest(true, result);
        var difference = 0;
        for (var i = 0; i < 16; i++) { difference |= expected[i] ^ value[3+i]; }
        var auth = _pendingCommand == CarKeyProfile.CMD_AUTH_ONLY;
        if (difference != 0 || (auth && result != 6)) { recover("Unverified reply", false); return; }
        _phaseTimer.stop();
        _pendingCommand = null; _part2 = null; _earlyStatus = null; _writeStage = 0;
        _requestId = null;
        _nonce = new [16]b;
        for (var j = 0; j < 16; j++) { _nonce[j] = expected[16+j]; }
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
    }
    private function armOperation() { _phaseTimer.stop(); _phaseTimer.start(method(:onOperationTimeout), 5000, false); }
    function onOperationTimeout() as Void {
        if (!_stopped && (_subscribing || _pendingCommand != null || (_state == STATE_CONNECTED && !_authenticated))) { recover("No confirmation", false); }
    }
    function onConnectionTimeout() as Void {
        if (!_stopped && (_state == STATE_SCANNING || _state == STATE_CONNECTING)) { recover("Connection timed out", true); }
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
        var uncertainPress = _pendingCommand == CarKeyProfile.CMD_PRESS;
        System.println("BLE recovery: state=" + _state + " write=" + _writeStage + " " + message);
        _nonce = null;
        _state = STATE_IDLE; // Invalidate state before stop/unpair callbacks.
        _phaseTimer.stop();
        stopScan(); releaseDevice();
        _authenticated = false; _subscribing = false;
        _pendingCommand = null; _part2 = null; _earlyStatus = null; _writeStage = 0;
        if (!preserveQueued || uncertainPress) { _hasPendingPress = false; }
        if (uncertainPress) {
            // Preserve only the query ID. No reconnect ever reconstructs PRESS.
            _checking = true;
            _intentTimer.stop(); _intentTimer.start(method(:onIntentTick), 1000, true);
        } else if (!_hasPendingPress && !_checking) { _intentTimer.stop(); }
        if (wasReady) { vibrateDisconnected(); }
        show(_uncertainOutcome ? "Unable to confirm" : message);
        _retries++;
        _phaseTimer.start(method(:onReconnectTimer), (_checking && _retries == 1) ? 400 : (_retries < 3 ? 1500 : 3000), false);
    }
    private function vibrateConnected() { vibratePattern([new Toybox.Attention.VibeProfile(100, 80)]); }
    private function vibrateDisconnected() { vibratePattern([new Toybox.Attention.VibeProfile(100, 80), new Toybox.Attention.VibeProfile(0, 60), new Toybox.Attention.VibeProfile(100, 80)]); }
    private function vibrateSuccess() { vibratePattern([new Toybox.Attention.VibeProfile(100, 200)]); }
    private function vibrateFailure() { vibratePattern([new Toybox.Attention.VibeProfile(100, 220), new Toybox.Attention.VibeProfile(0, 140), new Toybox.Attention.VibeProfile(100, 220)]); }
    private function vibratePattern(pattern) { if (Toybox.Attention has :vibrate) { Toybox.Attention.vibrate(pattern); } }
}
