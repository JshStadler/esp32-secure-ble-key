# ESPHome Gate BLE API 3.5

Use the [matched clients](../UPGRADE_V3.md) with this configuration. Full and
compact commands share a single write characteristic. Each key slot has its own
receipt identity. Duplicate IDs and result queries do not trigger the relay
or emit another Home Assistant event. See [the protocol](../PROTOCOL.md).

- The BLE server permits five simultaneous clients, with an independent challenge
  and retained receipt for each connection.
- The private owner PSK is the `ble_psk` secret. Keep it separate from
  your native API, Wi-Fi and Car credentials. Retire old shared secrets.
  The previous `ble_psk2` and static guest slots no longer grant access.
- Android **Manage access** provisions up to 16 guest credentials in NVS.
  Reboots and ordinary OTA installs retain the list. Protect the board,
  flash backups and compiled firmware. Raw flash is not encrypted by this app.

## Install with ESPHome OTA

Copy the complete `ESPHome_Gate_Firmware` directory from the release. Keep
`centurion-d5-evo-ble-v3.yaml`, `gate_mac.h`, `gate_state_v3.h`, `key_v3.h`, `access_v3.h`,
`access_esp_v3.h`, `car_presence_v3.h` and `components/gate_ble_signal/` together. Use ESPHome
2026.11.3, your own `secrets.yaml` and the [upgrade order](../UPGRADE_V3.md).
Changing the owner PSK requires a recompile. Changing a guest does not.

The production configuration preserves the installed controller identity
`centurion-d5-evo` and its original manual address `10.0.0.32`. The temporary
spare-board BLE indicator on GPIO2 has been removed, so the YAML is a drop-in
replacement for the existing gate controller wiring.

After boot, logs must show `gate-ble-v3.5.4-live` and
`max BLE clients = 5`. The same build string is exposed as the diagnostic
`BLE Firmware Build` text sensor. If either still says one client, clean the
ESPHome build files before installing again.

## Live status

The [live BLE service](../PROTOCOL.md#live-gate-status) and Home Assistant
use the same LED decoder. Closing needs two qualifying intervals (165–330
pulses/minute), opening needs three (70–145), and a steady position uses
the 2.1-second pulse timeout. Fault patterns take precedence. There is no
fixed post-press delay and no inferred position from relay activation.
When upgrading from before 3.5.2, also update `components/gate_ble_signal/gate_ble_signal.h`.
The gate sends each status update directly to each authenticated subscriber.
Five subscribers receive five notifications in total per state change.
When upgrading from 3.4, copy the new `gate_state_v3.h` beside the YAML.
Test with a phone and watch connected. Check that both show the same
state when a separate remote operates the gate. Check the final steady state
and reconnect after disabling a credential.

## Car presence in Home Assistant

Gate listens for the existing Car service UUID and public address. Set `car_ble_address`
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

Gate 3.5.4 requires both the YAML and `car_presence_v3.h`. Passive scans start
at most once every 12 seconds after a 15-second boot delay. Each scan stops
on the first matching advertisement. With no BLE connections the gate listens
for up to one second. With authenticated clients it requests 8.75 ms every
35 ms for up to two seconds, about 500 ms of listening in total. ESPHome's
automatic connection window counts outgoing BLE clients, so the gate selects
the window using its incoming server sessions.

Connecting or disconnecting pauses scans for eight seconds. The gate also
pauses during authentication, session shutdown, firmware updates and for
two seconds after a remote command. Interrupted scans do not count as misses.
Five minutes without a completed scan or sighting invalidates presence.
No sighting is saved to flash.

Every five minutes the ESPHome log reports cumulative `car_presence` statistics
for each scan mode used since boot, a change of target or toggling monitoring.
Each scan contributes one hit, one completed miss or one interruption.
`mean_first_ms` measures from scan request to first match (−1 without hits).
`mean_rssi` and `weakest` use only the first match of each scan, in dBm
(127 if unavailable). Misses also include time away from home. Compare modes
while the car is parked in the same place. These counters live in RAM.

After boot, changing the address or toggling monitoring, Home remains
unknown until two sightings confirm the car. If five minutes of scanning
pass without a confirmed sighting, check the address, car power, BLE
advertising, controller range and antenna placement. A scan with no
matches cannot establish whether an unseen car is away.

ESPHome logs show aggregate 30-second counts for packets received, address
matches, car service matches and fully accepted sightings. A lower packet count
is expected when scans finish early. Use **Car last seen** to check that
fresh sightings continue during a long phone connection. Other Bluetooth
addresses and payloads are never logged by this monitor.

This is an estimate of radio visibility. Walls, radio congestion, loss of
car power and a car using all three BLE connections can look like departure.
The public address and service UUID can be imitated. Never trigger a gate or
unlock action from presence alone. For timing comparisons, alternate the
monitoring switch off and on at the same distance and compare multiple cold
connections and verified presses using the app diagnostics.

## Home Assistant access management

Use an HTTPS Home Assistant installation with support for ESPHome action
responses. Install the 3.5 gate firmware first. The card needs no Home
Assistant backend integration or stored owner key.

1. Copy [remote-key-access.js](remote-key-access.js) to
   `/config/www/remote-key-access.js`. Add `/local/remote-key-access.js?v=320`
   as a JavaScript module under Settings → Dashboards → Resources.
2. Create an admin-only **Gate access** dashboard. Add a manual card
   containing `type: custom:remote-key-access`. The default action is
   `esphome.centurion_d5_evo_remote_access`. For another name set `service`
   to the actual action name without the `esphome.` prefix.
3. Open the card as an administrator and unlock with the private Gate
   owner key. Use only a trusted browser, HA server and dashboard resources.
   Any script running on that origin could read secrets during use. Never
   put the key into dashboard YAML, automation inputs or service data.
4. Select **Add device**, enter a name and generate an active or pending
   press-only key. Copy the entire `RKnn-…` value into Connect IQ or the
   guest phone's initial Gate PSK field. Use a private channel and clear
   the clipboard after use. For phone-to-phone enrollment without sharing a
   secret as text, the Android owner can still pair by QR or pairing text.
5. **Pending approval** lists invitations created here or by the Android
   owner. Choose **Approve** when ready. **Suspend** disables a key until
   **Resume**. **Rename** keeps the key and **Revoke** deletes it permanently.
   The owner is separate and cannot be removed here. Revoke and reissue
   if a key is lost. **Refresh** reads the current list after another edit.

The card locks after three minutes from the last request, on page hide
or removal, or via **Lock**. The gate rejects stale revisions. If the
connection drops while editing, unlock again and check the list before
retrying. **BLE Guest count** includes all active, suspended and pending
devices. Old numbered directory sensors and the legacy
`manage_remote` action are retired. The card encrypts names and credentials
in transit. The last successful press name remains visible in HA.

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

Current Android and Garmin clients receive the state through the authenticated
receipt and `9e` updates. Older Android clients can read the same decoded
state on `b1b2c3d4-e5f6-7890-abcd-ef123456789b` after full-width authentication.
Advertising contains no position or fault data.

## BLE signal readings

Use **Device health and BLE signal** to see both directions in Remote Key 3.5.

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
4. Connect with Remote Key 3.5 and verify it reaches `Ready`.
5. Press the app action once and confirm `relay_1` pulses for 300 ms.
6. Install the API-v3 Garmin Gate app and repeat the test using the watch.
7. Disconnect the Wi-Fi access point and confirm Android/watch BLE operation
   still works while the ESP attempts its normal Wi-Fi recovery.

The gate retains its API encryption, OTA, web server, cover, status detection
and fallback access point. Review any automations using the old BLE event names.
