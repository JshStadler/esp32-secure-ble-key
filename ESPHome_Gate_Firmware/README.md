# ESPHome Gate BLE API 3.0

Use the [3.0 clients](../UPGRADE_V3.md) with this configuration. Full and
split writes share a single command handler. Each key slot has its own
receipt identity. Duplicate IDs and result queries do not trigger the relay
or emit another Home Assistant event. See [the protocol](../PROTOCOL.md).

- The BLE server permits five simultaneous clients, with independent challenge,
  status, and Garmin split-write state for each connection.
- PSK updates over BLE are not exposed. Change the key slots in the YAML and
  their secrets in `secrets.yaml`, then reflash when needed.
- BLE transmit power is set to the classic ESP32 maximum of +9 dBm for both
  advertising and connections. Enclosure and antenna placement still affect range.

## Install with ESPHome OTA

Copy `centurion-d5-evo-ble-v3.yaml`, `gate_mac.h`, `key_v3.h` and
`components/gate_ble_signal/` together. The YAML uses local includes.

Keep the existing `secrets.yaml` with your installed Wi-Fi/API/OTA credentials
and BLE keys. Compile and install with the normal ESPHome OTA workflow.
This deployment configuration requires ESPHome 2026.10.0, preserves the second
key reference `!secret ble_psk2`, and uses OTA encryption inherited from the
existing native API key. Do not substitute validation credentials when flashing.

The first slot remains the generic `BLE Remote` and uses the existing secret:

```yaml
ble_psk: "replace-with-the-current-app-psk"
```

Up to five keys can be enabled in the `substitutions` block. An empty PSK
disables that slot. For example, to identify a phone and watch
separately, add secrets such as `ble_psk_phone` and
`ble_psk_watch`, then configure the slots like this:

```yaml
gate_ble_key_2_name: "Phone"
gate_ble_key_2_event: "phone"
gate_ble_key_2_psk: !secret ble_psk_phone
gate_ble_key_3_name: "Watch"
gate_ble_key_3_event: "watch"
gate_ble_key_3_psk: !secret ble_psk_watch
```

Enter the corresponding PSK in that phone app or Garmin build. Names are shown
in logs and the `Last BLE Remote` Home Assistant text sensor. Event IDs must
contain only lowercase letters, numbers, and underscores.

The production configuration preserves the installed controller identity
`centurion-d5-evo` and its original manual address `10.0.0.32`. The temporary
spare-board BLE indicator on GPIO2 has been removed, so the YAML is a drop-in
replacement for the existing gate controller wiring.

After boot, logs must show `gate-ble-v3.0.0-receipts` and
`max BLE clients = 5`. The same build string is exposed as the diagnostic
`BLE Firmware Build` text sensor. If either still says one client, clean the
ESPHome build files before installing again.

Successful BLE operations trigger the Home Assistant event entity
`Gate BLE Remote`. Its event type identifies the configured key and transport,
for example `phone_android_press` or `watch_garmin_press`.
A phone using split writes also gets the Garmin suffix. This distinguishes BLE operations from presses initiated through Home Assistant.

Gate state is decoded from the controller LED with ESPHome's interrupt-backed
`pulse_meter`, while a polling view of the same GPIO resolves the final steady
Open/Closed state. Opening and Closing require consecutive samples, and the
more specific No Mains and Low Battery sequences are evaluated before the
broader motion/pillar ranges. Decoder thresholds are substitutions at the top
of the YAML so they can be tuned from real diagnostic pulse-rate logs.

The same decoded state is available to the Android app through read-only API-v3
characteristic `b1b2c3d4-e5f6-7890-abcd-ef123456789b`. It is not placed in the
public advertisement: each BLE session must first authenticate successfully.
The app reads it while connected and shows Open, Closed, Opening, Closing, or
the relevant controller warning on that device card.

## BLE signal readings

Use **Device health and BLE signal** to see both directions in Remote Key 3.0.

The optional `signal1` capability uses characteristic
`b1b2c3d4-e5f6-7890-abcd-ef123456789c`. Only an authenticated, non-closing session
can request or read a result. An eight-byte random request ID is written with
response. A read returns ten bytes: state (0 waiting, 1 ready, 2 unavailable),
the eight-byte request ID, and signed RSSI (127 if unavailable). All packets fit
the default MTU. The Android app retries waiting reads for at most 2.5 seconds;
only opening health or explicitly refreshing it initiates a diagnostic.

The component tracks five sessions, matches controller results to the peer,
request and connection generation, and rejects late results after a reconnect.
If the controller never returns a callback, further ESP-side RSSI requests
remain unavailable until the callback drains or BLE restarts; key operations
and phone-side RSSI continue normally. No diagnostic schedules an automatic
restart, radio scan or relay operation. Full car-style firmware health is not
implemented on the gate.

After updating, test both readings near and far; Refresh with the phone and
watch connected together; disconnect/reconnect during Refresh; and confirm
ordinary phone/watch presses and live gate state still work. Verify the relay
does not operate simply by opening health. Physical validation is still needed.

## Legacy v1 rollback files

`secure_ble_key_v1.yaml` and `secure_ble_key_v1.h` remain only as a rollback
reference for the earlier compatibility prototype. Do not include them in the
API-v3 configuration.

Do not change the existing Wi-Fi or API `reboot_timeout` settings for this use
case. BLE and Wi-Fi can operate concurrently; if Wi-Fi is lost, ESPHome may
continue its normal recovery/reboot behaviour and BLE will be available between
reboots.

## Test sequence

1. Disconnect the gate motor from the relay output if possible, or otherwise
   put the gate in a state where an unexpected pulse is safe.
2. Compile and upload the combined configuration through normal ESPHome OTA.
   Use USB only if the current node is not OTA-capable or recovery is needed.
3. Confirm the ESP advertises gate service
   `b1b2c3d4-e5f6-7890-abcd-ef1234567890`.
4. Connect with Remote Key 3.0 and verify it reaches `Ready`.
5. Press the app action once and confirm `relay_1` pulses for 300 ms.
6. Install the API-v3 Garmin Gate app and repeat the test using the watch.
7. Disconnect the Wi-Fi access point and confirm Android/watch BLE operation
   still works while the ESP attempts its normal Wi-Fi recovery.

The package does not alter the existing Home Assistant API, OTA, web server,
cover, status detection, or fallback access-point configuration.
