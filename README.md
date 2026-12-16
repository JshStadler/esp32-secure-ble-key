# Remote Key

Remote Key lets an Android phone or Garmin watch press a physical remote
button over Bluetooth Low Energy. An ESP32-C3 operates the car remote.
An ESPHome controller operates the Centurion gate and reports its position.
Both work locally. The car controller has no ignition control.

## Install

Start with the [installation and access guide](UPGRADE_V3.md). It covers
the controller setup, Android pairing, Garmin watch keys and owner recovery.

| Component | Current version | Setup and source |
| --- | --- | --- |
| Car | [3.5.5 signed OTA](https://github.com/JshStadler/esp32-secure-ble-key/releases/tag/firmware-v3.5.5) | [Build and power](ESP32-C3_Firmware/BUILD_NOTES.md) · [USB recovery](ESP32-C3_Firmware/OTA_BOOTSTRAP.md) |
| Gate | [3.5.4 ESPHome project](https://github.com/JshStadler/esp32-secure-ble-key/releases/tag/gate-v3.5.4) | [Configuration, Home Assistant and car presence](ESPHome_Gate_Firmware/README.md) |
| Android | [3.5.4](https://github.com/JshStadler/esp32-secure-ble-key/releases/tag/android-v3.5.4) | [App, widgets and build instructions](Native_Android_Application/README.md) |
| Garmin | 3.5.4 | [Car](Garmin_Watch_App/README.md) · [Gate](Garmin_Gate_Watch_App/README.md) · [Shared BLE client](Garmin_Shared/) |

Use the Play testing track for Play installations. For the gate, download
the full ZIP and keep the headers and local component with the YAML.
The car's signed OTA file updates a provisioned controller. A blank board
also needs USB provisioning.

## Access and recovery

- Store a separate private owner key for each controller in a password
  manager. The owner key restores access on a replacement phone.
- Issue up to 16 named press-only credentials per controller. Pair a phone
  by QR or text. Create a separate watch key for each Garmin app. Suspend
  or revoke one entry without changing the others.
- Manage the car in Android **Manage access** and the gate in
  [Home Assistant](ESPHome_Gate_Firmware/README.md#home-assistant-access-management).
  Keep the owner key off the watch.
- Android protects stored keys with Android Keystore. Use **Recover key**
  after an interrupted car owner key change. Keep physical access available.
  See [signing and credentials](SIGNING_KEYS.md) before building releases.

## Connections and status

A tap can queue while the device connects. Cancel before dispatch to stop
the pending press. The phone and watch send one command write per press
and verify the controller's signed receipt. After a lost reply they can
query the original transaction without repeating the press. Check the
physical state before trying again if the result is uncertain.

Garmin and Android connections with MTU 23–35 use compact commands.
Maintenance and access management require a full Android connection.
The [protocol reference](PROTOCOL.md) covers both formats, challenge
rotation, recovery and the live relay limitation.

The gate sends an authenticated position snapshot and subsequent changes
to subscribed clients. The widget clears its position badge on disconnect.
Relay acceptance can precede motion. A receipt cannot confirm that the
gate finished moving or the car locked. Car presence comes from passive
BLE scans at the gate. Never use presence alone to authorize entry.

A cold tap needs a setup command followed by the press. A ready session
needs only the press. Status subscriptions are separate from command writes.

## Car power and diagnostics

The C3 uses dynamic frequency scaling from 10 to 80 MHz, tickless idle
and Bluetooth modem sleep with the main crystal kept on. Wi-Fi stays
off at runtime. The controller stays awake for the button pulse. The
watchdog and BLE recovery run without scheduled restarts.

Open **Car Health** to check the running build, OTA validation, uptime,
reset reason, memory, signal strength and recovery counters. The
`test LS` percentage estimates time spent in automatic light sleep since
boot. Measure average current on the installed supply to quantify savings.

The default advertising interval changes from 50–100 ms to 200–400 ms
after 60 seconds without activity. Both transmit power targets default
to +9 dBm. Updates preserve saved settings. See
[radio settings](Native_Android_Application/README.md#standalone-esp-radio-settings)
to change the intervals or power. The inactive target affects advertising
only. A connected link keeps the recent power target.

## Car hardware

- **MCU:** ESP32-C3 SuperMini
- **Power:** Car 12V through a buck converter to 3.3V (powers both the ESP32 and the remote)
- **Remote:** Car remote with a physical button — GPIO wired directly across the button
- **Reference wiring** applies to the installed remote with a shared 3.3 V supply and ground.

### Single-button remote

```
Car 12V ──► Buck Converter ──► 3.3V ──┬──► ESP32-C3 3.3V rail
                                       └──► Remote (replaces batteries)

ESP32-C3 GPIO 5 ──► Remote button (non-supply leg)
                     Remote button (other leg) ──► 3.3V or GND (depends on remote)
```

GPIO 5 is used because it has no strapping function on the C3 and is safe for clean digital I/O. Avoid GPIO 2/8/9 (strapping/LED/boot button) and GPIO 18/19 (USB-CDC needed for flashing).

### Button polarity

Use a multimeter to check which side of the remote's button connects to the supply rail:

- **One leg on 3.3V:** The button pulls the encoder input HIGH when pressed. Set `BUTTON_ACTIVE_HIGH true`.
- **One leg on GND:** The button pulls the encoder input LOW when pressed. Set `BUTTON_ACTIVE_HIGH false`.

Wire GPIO 5 to the **other leg** (the encoder input side).

Confirm the remote's voltage and switching circuit before using this wiring.
Other remotes may require isolation or level conversion.

### Firmware configuration

See [main.c](ESP32-C3_Firmware/main/main.c) and [radio_config.h](ESP32-C3_Firmware/main/radio_config.h) for the defaults.

| Constant | Default | Description |
|---|---|---|
| `DEFAULT_PSK` | `CHANGE_ME_before_flashing_32chars!` | Disabled fallback. Provision NVS separately |
| `BUTTON_GPIO` | `GPIO_NUM_5` | GPIO pin wired to remote button |
| `BUTTON_ACTIVE_HIGH` | `true` | `true` if button connects to VCC, `false` if to GND |
| `BUTTON_PULSE_MS` | `300` | Button press duration in ms |
| `DEBUG_LED_ENABLED` | undefined | Define to enable debug LED on button press |
| `DEBUG_LED_GPIO` | `GPIO_NUM_8` | GPIO for debug LED (SuperMini onboard LED) |
| `BLE_DEVICE_NAME` | `BLE-Device` | BLE advertised name |
| `RADIO_DEFAULTS` in `main/radio_config.h` | `80, 160, 320, 640, 60, 9, 9` | Recent and inactive interval limits (0.625 ms units), timeout (seconds), recent and inactive power (dBm) |
| `MAX_CONNECTIONS` | `3` | Simultaneous BLE connections |
| `UNAUTH_TIMEOUT_SEC` | `20` | Absolute deadline to authenticate |
| `AUTH_TIMEOUT_SEC` | `1800` | Authenticated inactivity timeout |
| `PM_MAX_FREQ_MHZ` | `80` | DFS max CPU frequency |
| `PM_MIN_FREQ_MHZ` | `10` | DFS min CPU frequency |

## Garmin development and diagnostics

**Requirements:** Connect IQ SDK with `minSdkVersion 5.2.0` or newer. The
current Car and Gate builds target the Forerunner 165, 165 Music, 265, 265S,
and 965.

For a watch connection timeout, first record whether the screen stays at
Scanning, reaches Connecting, or reaches Authenticating. In the current watch
state machine, a connection timeout occurs before authentication completes and
does not by itself indicate a wrong PSK. Capture a baseline before using MENU to
discard a cached pairing.

To enable watch logs, connect by USB and find the watch application's PRG
filename under `GARMIN/APPS`. Create an empty file with the same base name and
the `.TXT` extension under `GARMIN/APPS/LOGS` (for example, `ABC12345.PRG`
corresponds to `LOGS/ABC12345.TXT`). Disconnect USB, reproduce two or three
connection attempts, reconnect, and copy the TXT and corresponding BAK if
present. Logs are not created automatically. `CIQ_LOG.YML` in that folder records
application crashes. Do not delete
PRG, SET or DAT files to enable logging. Record the watch software/app versions
and the gate's reported BLE build, and correlate attempts with ESPHome logs.

## Support and license

[Privacy policy](Native_Android_Application/app/src/main/res/raw/privacy_policy.html) ·
[Support](mailto:info@6675162.xyz) · [MIT license](LICENSE) ·
[Release history](https://github.com/JshStadler/esp32-secure-ble-key/releases)
