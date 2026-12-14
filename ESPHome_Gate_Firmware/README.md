# ESPHome Gate BLE API 3.1

Use the [3.1 clients](../UPGRADE_V3.md) with this configuration. Full and
split writes share a single command handler. Each key slot has its own
receipt identity. Duplicate IDs and result queries do not trigger the relay
or emit another Home Assistant event. See [the protocol](../PROTOCOL.md).

- The BLE server permits five simultaneous clients, with independent challenge,
  status, and Garmin split-write state for each connection.
- The private owner PSK is the `ble_psk` secret. Keep it separate from
  your native API, Wi-Fi and Car credentials. Retire old shared secrets.
  The previous `ble_psk2` and static guest slots no longer grant access.
- Android **Manage access** provisions up to 16 guest credentials in NVS.
  Reboots and ordinary OTA installs retain the list. Protect the board,
  flash backups and compiled firmware. Raw flash is not encrypted by this app.

## Install with ESPHome OTA

Copy the complete `ESPHome_Gate_Firmware` directory from the release. Keep
`centurion-d5-evo-ble-v3.yaml`, `gate_mac.h`, `key_v3.h`, `access_v3.h`,
`access_esp_v3.h`, `car_presence_v3.h` and `components/gate_ble_signal/` together. Use ESPHome
2026.10.0, your own `secrets.yaml` and the [upgrade order](../UPGRADE_V3.md).
Changing the owner PSK requires a recompile. Changing a guest does not.

The production configuration preserves the installed controller identity
`centurion-d5-evo` and its original manual address `10.0.0.32`. The temporary
spare-board BLE indicator on GPIO2 has been removed, so the YAML is a drop-in
replacement for the existing gate controller wiring.

After boot, logs must show `gate-ble-v3.1.4-presence` and
`max BLE clients = 5`. The same build string is exposed as the diagnostic
`BLE Firmware Build` text sensor. If either still says one client, clean the
ESPHome build files before installing again.

## Car presence in Home Assistant

Gate 3.1.4 listens for the existing Car service UUID and public address. Set `car_ble_address`
in your private YAML to the Bluetooth address in Android car card settings.
Use the colon-separated form, for example `"AA:BB:CC:DD:EE:FF"`. The
repository template leaves this blank. An empty or malformed address
disables scanning. The gate never needs the car key.

Open the Centurion device in Home Assistant.

| Entity | Meaning |
| --- | --- |
| Car home | Presence after two matching public advertisements at least one second apart within 90 seconds. Away requires a previous confirmation, five minutes since the last sighting and 25 complete missed scans. |
| Car presence monitoring | Turn off to stop scanning immediately. The switch preference survives reboot. |
| Car presence status | Checking, Monitoring, Paused, Disabled, No car confirmed or Set car BLE address. |
| Car BLE signal | Smoothed RSSI in dBm. Becomes unknown after 90 seconds without a match, at the next 30-second refresh. |
| Car last seen | Seconds since a matching packet, sampled every 30 seconds. Unknown until a sighting. |

The gate listens passively for one second every 12 seconds while idle, after the first
15 seconds of boot. A gate BLE connection pauses scans until eight seconds
after the last disconnect. Gate firmware uploads also pause them. Long
pauses invalidate presence after five minutes. A phone that keeps its gate
connection open can therefore prevent updates. No sighting is saved to flash.
After boot, changing the address or toggling monitoring, Home remains
unknown until two sightings confirm the car. If five minutes of scanning
pass without a confirmed sighting, check the address, car power, BLE
advertising, controller range and antenna placement. A scan with no
matches cannot establish whether an unseen car is away.

ESPHome logs show aggregate 30-second counts for all packets, address
matches, car service matches and fully accepted sightings. Other Bluetooth
addresses and payloads are never logged by this monitor.

This is an estimate of radio visibility. Walls, radio congestion, loss of
car power and a car using all three BLE connections can look like departure.
The public address and service UUID can be imitated. Never trigger a gate or
unlock action from presence alone. For timing comparisons, alternate the
monitoring switch off and on at the same distance and compare multiple cold
connections and verified presses using the app diagnostics.

## Home Assistant access management

Keep the native API encryption key private. Treat users and automations
allowed to call the ESPHome management action as gate administrators. A
BLE guest credential alone cannot call that action. Limit access in your
Home Assistant deployment before enabling control for other users.

For a new device, choose **Manage access → Add device** on the owner's
Android phone while connected to Gate. Give each watch or phone a name,
such as `Sam watch`. A watch gets an independently generated key to paste
into Connect IQ once. A phone exchanges QR codes or the same text and
derives a key. Select **Pending** to finish pairing now and activate later
in HA, or **Approve** to allow presses immediately.

The directory uses four short text entities to fit all 16 devices into HA
state strings. The numbers identify guest slots. For example, `2 Sam watch
(pending)` appears in the first page. To activate it use slot 2, operation
`approve` and the current revision. Do not enter the owner key in HA.

**BLE Access 1 to 4** through **BLE Access 13 to 16** show slot, name and
status. **BLE Guest count** includes suspended and pending slots.
**BLE Access revision** identifies the current list. Copy its integer value
before each change. It changes at restart or after an edit. A stale request
is refused, even when a revoked slot has been reused.

In Developer Tools → Actions, choose the ESPHome action ending in
`_manage_remote`. For example, to approve a pending entry in slot 3,
substitute the actual action name and current revision below.

```yaml
action: esphome.centurion_d5_evo_manage_remote
data:
  operation: approve
  slot: 3
  revision: 12345
  label: ""
```

The operations are `approve`, `suspend`, `resume`, `revoke` and `rename`.
Supply a 1–20 character printable ASCII `label` without a vertical bar for
`rename`. Leave it empty for the other operations. Check **BLE Access result**
and the refreshed directory. Provision new keys through the owner phone.
Choose **Pending** there to defer activation until approval in HA or Android.
An OTA reflash is unnecessary. No keys appear in the published directory.

**Gate BLE Remote** emits `owner_press` or `guest_1_press` through
`guest_16_press` for a new accepted press. Update old transport-based
automations. **Last BLE Remote** supplies the configured name. Slot numbers
can be reused, so review slot-specific automations before reassigning one.
Queries, repeats, rejected requests and list edits never emit a press event.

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

Use **Device health and BLE signal** to see both directions in Remote Key 3.1.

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
4. Connect with Remote Key 3.1 and verify it reaches `Ready`.
5. Press the app action once and confirm `relay_1` pulses for 300 ms.
6. Install the API-v3 Garmin Gate app and repeat the test using the watch.
7. Disconnect the Wi-Fi access point and confirm Android/watch BLE operation
   still works while the ESP attempts its normal Wi-Fi recovery.

The gate retains its API encryption, OTA, web server, cover, status detection
and fallback access point. Review any automations using the old BLE event names.
