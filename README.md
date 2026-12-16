# Remote Key 3.5

Remote Key lets a phone or watch press a physical remote button over Bluetooth
Low Energy. The standalone ESP32-C3 controls a car remote. The ESPHome build
controls a Centurion gate and reports its controller state. Both work locally
without a cloud account. The car project does not control ignition.

## Car firmware 3.5.5

[Download the signed car OTA](https://github.com/JshStadler/esp32-secure-ble-key/releases/tag/firmware-v3.5.5)
or check for firmware updates in Remote Key. This car-only update enables
BLE modem sleep between radio events and keeps the main crystal on for timing.
The controller stays awake during button pulses. Existing keys, advertising
intervals, transmit power settings and phone and watch apps continue to work.

Build `5ac3a9d482e1` is the same image used for the field trial. If you already
run this build, no reflash is needed. The `test LS` value in Car Health estimates
the share of uptime spent in automatic light sleep. Measuring current at the
supply is still necessary to quantify battery savings.

## Reliability in 3.5.4

- Android dashboard and widget taps wake a waiting retry. If a direct link
  stalls for 2.5 seconds, one short scan targets the same Bluetooth address.
  The original tap deadline still applies. A lost receipt only permits a query.
- Car notification setup can fall back to reading the signed result. Logs
  include scan, connection and receipt timing.
- Both Garmin apps space out unattended retries up to 20 seconds. A tap
  wakes the wait immediately. Receipt recovery keeps its short retries.
- [Car firmware 3.5.4](https://github.com/JshStadler/esp32-secure-ble-key/releases/tag/firmware-v3.5.4)
  removes scheduled restarts. Radio settings and watchdogs are unchanged.
- The gate logs separate idle and connected scan statistics in RAM.
  Update the YAML and car presence header together.

## Live gate status in 3.5

Install the [gate firmware](https://github.com/JshStadler/esp32-secure-ble-key/releases/tag/gate-v3.5.4)
first, then [Android 3.5.4](https://github.com/JshStadler/esp32-secure-ble-key/releases/tag/android-v3.5.4)
and BLE Gate Key 3.5.4. Use the ZIP for a complete ESPHome project.
Keep your private settings and follow the [gate installation guide](ESPHome_Gate_Firmware/README.md).
Car firmware 3.4.x and BLE Car Key 3.3.x
can stay installed. For a move from v2, read the [upgrade guide](UPGRADE_V3.md)
before replacing any apps. Keep a physical remote available during setup.

- The gate sends its decoded position or fault in the authenticated reply,
  including on a watch or an Android connection with MTU 23.
- The app subscribes once and receives changes when the gate confirms them.
  The gate pushes a fresh snapshot on subscription. A single fallback
  read covers a missed first update. Waiting for it does not block a press.
- In 3.5.2 each subscriber gets only its own updates. If status setup fails,
  Android labels the last known state and keeps the button available.
- Android 3.5.3 shows gate status on home screen widgets while connected.
  The 1×1 widget clears its position badge on disconnect.
- **Press accepted** confirms the controller invoked the relay. The position
  can still read **Closed** until the LED pattern confirms **Opening**.
  Check the gate directly if movement or a clear path matters.
- No position is broadcast in advertising. [Protocol details](PROTOCOL.md#live-gate-status)
  cover the signed snapshot, private updates and fallback for older devices.

## Access and connectivity

- One private owner PSK per controller restores access on a replacement phone.
  **Manage access** issues up to 16 independent, named press-only credentials.
  Pair a phone with QR codes or their text equivalents. Issue a separate
  key for each Garmin watch.
  Suspend or revoke one credential without changing the rest.
- Both clients and controllers derive the next single-use challenge from the
  verified reply. The normal path removes a challenge read on the watch and
  Gate, and the challenge notification on Car. Android reads the initial
  challenge with the identity and defers maintenance subscriptions.
- [Home Assistant](ESPHome_Gate_Firmware/README.md#home-assistant-access-management)
  manages named gate devices and generates press-only keys. The owner unlocks
  the card locally. Service events contain no plaintext credentials.
- Garmin and Android at MTU 23–35 use compact commands. Setup and recovery each use
  20 bytes. A ready press uses 18. Both read the signed receipt
  directly. Setup uses a 96-bit client proof and a 56-bit client challenge.
  Presses, queries and all replies retain 128-bit tags. See the
  [wire format](PROTOCOL.md#compact-commands).
- From 3.4.2 the car defaults to +9 dBm even while inactive. Saved settings take priority. Compare timings
  and energy on hardware before drawing conclusions about speed or battery life.

See the [3.1.1 review and remaining hardware checks](REVIEW_3_1_1.md).

## Dashboard and reliability

- The dashboard shows ready devices, live gate state, an explicit setup
  action, a per-device countdown and a cancel button while a press is queued.
  Saving a key never doubles as a press.
- A phone or watch can distinguish a verified acceptance, a busy device and an
  unknown result. If the link breaks it can check the original transaction
  without sending a second press. Both firmware targets run the same code.
- Car and Gate authenticate both sides of the exchange. The request still
  fits one write even at MTU 23. Small MTU connections are press-only,
  including when using the owner key. Use a full connection for management.
- The Garmin apps share one view and BLE state machine. SELECT queues or
  cancels a press. The display distinguishes sending from checking a result.
- Blank boards can be provisioned separately from the signed application.
  Production binaries do not need device-specific credentials.

## 🛠️ How It Works

The ESP32-C3 sits inside the car, powered from the 12V system via a buck converter. A GPIO pin is wired directly across the car remote's button — no MOSFET or relay needed since both share the same 3.3V supply. When you want to unlock the car, the native Android app (or the Garmin watch app) connects over BLE, completes an HMAC-SHA256 challenge-response handshake using a pre-shared key (PSK), and sends a command. The ESP32-C3 verifies the HMAC and drives the GPIO to simulate a button press on the remote.

The C3 firmware uses ESP-IDF, FreeRTOS tickless idle, and dynamic frequency scaling. BLE modem sleep is enabled in 3.5.5. Battery draw depends on the board, converter, remote and radio activity.

## 🧱 Project Structure

```
Native_Android_Application/      Native Kotlin multi-device Android app — recommended
Android_Flutter_Application/     LEGACY Flutter mobile app — unsupported
Garmin_Watch_App/                Garmin Connect IQ car watch app
Garmin_Gate_Watch_App/           Garmin Connect IQ gate watch app
ESP32-C3_Firmware/               ESP32-C3 ESP-IDF firmware (PlatformIO) — recommended
ESPHome_Gate_Firmware/            ESPHome gate BLE API-v3 firmware
ESP32_Arduino_Firmware/          LEGACY ESP32 Arduino proof of concept — unsupported
ESP32-C3_Arduino_Firmware/       LEGACY ESP32-C3 Arduino proof of concept — unsupported
```

> **Legacy firmware:** Both Arduino firmware directories are retained only for
> historical reference and migration. They are not maintained, are not included
> in releases, and should not be used for new installations. Use
> `ESP32-C3_Firmware/` for reliable simultaneous phone/watch connections.

> **Legacy mobile app:** `Android_Flutter_Application/` is retained for history
> and migration only. New development and release APKs use
> `Native_Android_Application/`.

## Authentication and recovery

Each remote has its own secret. A random challenge, device family, operation
and random request ID are authenticated with HMAC-SHA256. The device returns
an authenticated result tied to that exchange. See [PROTOCOL.md](PROTOCOL.md)
for packet layouts, timeouts and security limitations.

The default Android launch gate uses device authentication. The app stores
keys with Android Keystore. A car key change requires device authentication
and keeps both candidate keys encrypted until a verified receipt or recovery.
Use **Recover key** after an interruption. Gate keys are managed in ESPHome.
Keep an independent key backup and retain physical access during migration.

## ⚡ Power Efficiency (ESP32-C3)

The C3 firmware is designed for long term always-on operation in a parked vehicle:

| Metric             | Value                            |
|--------------------|----------------------------------|
| Idle current draw  | Measure on installed hardware       |
| CPU idle frequency | 10 MHz (auto-scaled via DFS)     |
| CPU active freq    | 80 MHz                           |
| Sleep mode         | Tickless idle + DFS configured      |
| Wi-Fi              | Excluded at build time           |
| BLE modem sleep    | Enabled with main crystal retained  |

Achieved through ESP-IDF features unavailable in the Arduino framework:
- `CONFIG_PM_ENABLE` + `CONFIG_FREERTOS_USE_TICKLESS_IDLE`
- Dynamic frequency scaling between 10 MHz and 80 MHz
- Wi-Fi stack stripped from the build (saves ~100 KB flash, ~40 KB RAM)
- Application USB Serial/JTAG controller and both console routes disabled in
  production; ROM USB recovery remains available
- Button GPIO held in high-impedance idle (zero quiescent current)
- Watchdog and BLE health recovery remain active without scheduled restarts

## Device health and updates

Open **Device health and BLE signal** on a gate to see the radio measurements
in both directions. These diagnostics run on explicit requests.

In the Android app, open a Car device's **Settings > Device health and firmware
version**. Opening this view requests one authenticated snapshot. **Refresh**
requests another; normal connections and background operation do not fetch
health data. Closing the view cancels a request waiting for a connection.

The view shows the **running firmware version**, build fingerprint, OTA validation
state, uptime, last reset reason, free/minimum memory, BLE connection count, and
advertising/stale-connection recovery counts. Requested snapshots are included
in the diagnostic log for export.

After BLE OTA, keep power stable and allow about one minute after reboot before
refreshing this view. Check that the expected version is running and **OTA status:
Validated** appears. The firmware confirms a pending image only after a continuous
minute of healthy advertising/BLE host maintenance and an active task watchdog.
Failed health checks leave rollback enabled; validation has a two-minute limit.
This checks firmware operation, not physical button wiring or radio range.

The installed [3V31A-BUCK-REG converter](https://www.robotics.org.za/3V31A-BUCK-REG)
feeds the ESP's 3.3V rail directly. Firmware cannot determine its input current
or car battery voltage from that regulated supply. No battery percentage or
estimated current is displayed, and no manual measurements are needed to use
the health view. To tune advertising, use **Device health → Radio settings**.
With 3.4.2, fresh car installations and Android’s **Restore defaults** use
+9 dBm for connected links, recent advertising and inactive advertising.
Advertising slows from 50–100 ms to 200–400 ms after 60 seconds. To keep a
custom timer, change only the power selectors and tap **Save to ESP**.
You can also set the recent and inactive intervals (a fixed value or min-max range,
20-2000 ms) and the inactivity duration (5-3600 seconds), then **Save to ESP**.
Values must use BLE's 0.625ms units; multiples of 5ms are easiest to enter.
Settings persist in NVS and apply without rebooting or disconnecting existing
clients. **Restore defaults** selects 50-100ms recent, 200-400ms inactive, and
60 seconds; press Save to apply. Increasing intervals may slow discovery.

The health snapshot reports the current advertising mode and saved intervals.
Reading it does not extend the recent-activity window. Connection/disconnection
events and authenticated commands do extend that window. A BLE timer switches
to inactive mode at the chosen deadline, with maintenance as a fallback.

## 🖥️ Hardware

- **MCU:** ESP32-C3 SuperMini (recommended) or standard ESP32 (POC, not maintained)
- **Power:** Car 12V through a buck converter to 3.3V (powers both the ESP32 and the remote)
- **Remote:** Car remote with a physical button — GPIO wired directly across the button
- **No MOSFET needed** when the remote runs on the same 3.3V supply as the ESP32

### 🔌 Wiring Diagram (Single button remote)

```
Car 12V ──► Buck Converter ──► 3.3V ──┬──► ESP32-C3 VIN
                                       └──► Remote (replaces batteries)

ESP32-C3 GPIO 5 ──► Remote button (non-supply leg)
                     Remote button (other leg) ──► 3.3V or GND (depends on remote)
```

GPIO 5 is used because it has no strapping function on the C3 and is safe for clean digital I/O. Avoid GPIO 2/8/9 (strapping/LED/boot button) and GPIO 18/19 (USB-CDC needed for flashing).

### 🔄 Button Polarity

Use a multimeter to check which side of the remote's button connects to the supply rail:

- **One leg on 3.3V:** The button pulls the encoder input HIGH when pressed. Set `BUTTON_ACTIVE_HIGH true`.
- **One leg on GND:** The button pulls the encoder input LOW when pressed. Set `BUTTON_ACTIVE_HIGH false`.

Wire GPIO 5 to the **other leg** (the encoder input side).

> **Note:** If your remote operates at a different voltage than 3.3V, you'll need a relay or N-Channel MOSFET (e.g. BS170) between the GPIO and the button, plus a separate regulator for the remote.


## 🚀 Getting Started

### 💻 ESP32-C3 Firmware

**Requirements:** [PlatformIO](https://platformio.org/) (CLI or VS Code extension). The ESP-IDF toolchain is installed automatically by PlatformIO on first build.

Build from `ESP32-C3_Firmware/` with `pio run -e esp32c3`. Keep the sibling
`ESPHome_Gate_Firmware/` folder in place for the shared protocol header.
Use the [upgrade guide](UPGRADE_V3.md) to choose the correct installation
method for an existing ESP or a blank board.

The first upgrade from the original single-app layout to signed BLE OTA needs
four USB-flashed binaries at specific offsets while preserving NVS. See
[`ESP32-C3_Firmware/OTA_BOOTSTRAP.md`](ESP32-C3_Firmware/OTA_BOOTSTRAP.md) for
the files, partition values, exact command, PSK-preservation warning, and later
mobile BLE-OTA procedure.

Release binaries are signed. Private signing keys and device PSKs are excluded
from Git; use your own keys when building a fork. Keep device PSKs in a password
manager and, for ESPHome, an ignored `secrets.yaml`. See
[signing and credentials](SIGNING_KEYS.md) for build inputs and update compatibility.

### 📱 Android App (native Kotlin)

The native Android app is **Remote Key**, with release application ID
`dev.logiclabs.remotekey`. See the
[Android app README](Native_Android_Application/README.md) for features, build
instructions, and migration from the previous application ID.

Remote Key has no ads. Privacy and support: **info@6675162.xyz**. The
[privacy policy](Native_Android_Application/app/src/main/res/raw/privacy_policy.html)
is also available offline inside the app.

Use the Play testing track for a Play installation. For local builds, use JDK 21 and Android SDK 36.

```powershell
cd Native_Android_Application
$env:JAVA_HOME = 'C:\path\to\jdk-21'
.\gradlew.bat assembleRelease
```

The APK is written to `Native_Android_Application/app/build/outputs/apk/release/`.
See `Native_Android_Application/README.md` for release-signing configuration.

On first launch, set the per-device PSKs in the app to match what you flashed onto
the ESP32-C3. The app stores it in encrypted secure storage and requires device
authentication by default. Use **App Settings → Require device authentication**
to disable the launch gate during periods of frequent use. PSK changes remain
protected by device authentication even when the main app gate is disabled.

**Device Settings → Use cached device address** enables an optional lower-latency
direct connection. After three failed cached attempts the app automatically
switches to filtered scanning. Failed connection attempts back off.

The native app also includes connection diagnostics, shareable logs, a seven-day
operation history, and optional location pins for the latest 30 foreground
sessions. Location recording is opt-in per device, allowing the mobile car to
record locations while leaving a fixed gate disabled, and does not affect BLE
operation.

**Logs** can be filtered by category, device, local calendar day, and search
text. **Export** saves or shares a text file containing the matching displayed
entries and filter details. **Clear** also respects the selected filters.
Diagnostics remain available for 24 hours, operations for seven days, and
locations for the latest 30 sessions; filters cannot recover expired records.

Choose your device types on first launch. Cards can be renamed, removed,
or extended with additional Standalone or ESPHome devices. Each card keeps its
own encrypted PSK, BLE address, history filter, and location preference. The
Gate card displays live controller state after authentication, while Standalone car
firmware can be updated in-app using signed BLE OTA images.

Switching away keeps phone connections available for two minutes. Returning
within that window reuses them; otherwise the app reconnects when opened.
Android shows a quiet connection-service notification during the grace period.
An active firmware update finishes before the timeout disconnects the car.



### ⌚ Garmin Watch App

**Requirements:** Connect IQ SDK with `minSdkVersion 5.2.0` or newer. The
current Car and Gate builds target the Forerunner 165, 165 Music, 265, 265S,
and 965.

> **Note:** The minimum SDK version may be able to be lowered for older devices,
> but this has not been tested. Any additional watch model must also be added to
> both app manifests and tested with its BLE implementation.

Create a separate press-only key for each watch app in **Manage access**.
Paste it into the app's masked Garmin Connect or Connect IQ setting. The Car
and Gate apps can coexist. Keep the owner PSK off the watch.

- **SELECT** sends a press when ready or queues it for up to ten seconds.
  Press SELECT again to cancel a queued press. While a request is being
  sent or checked, SELECT cannot start another.
- **BACK** exits the app. Healthy pairings are retained.
- **MENU** (long-press UP) resets pairing when no press is in flight.

Each launch authenticates before showing Ready. Both watch apps close after
two minutes of inactivity.

For a watch connection timeout, first record whether the screen stays at
Scanning, reaches Connecting, or reaches Authenticating. In the current watch
state machine, a connection timeout occurs before authentication completes and
does not by itself indicate a wrong PSK. Capture a baseline before using MENU to
discard a cached pairing.

To enable watch logs, connect by USB and find the Gate Key application's PRG
filename under `GARMIN/APPS`. Create an empty file with the same base name and
the `.TXT` extension under `GARMIN/APPS/LOGS` (for example, `ABC12345.PRG`
corresponds to `LOGS/ABC12345.TXT`). Disconnect USB, reproduce two or three
connection attempts, reconnect, and copy the TXT and corresponding BAK if
present. Logs are not created automatically. `CIQ_LOG.YML` in that folder records
application crashes, rather than ordinary connection timeouts. Do not delete
PRG, SET or DAT files to enable logging. Record the watch software/app versions
and the gate's reported BLE build, and correlate attempts with ESPHome logs.


## BLE service details

See [API 3.5](PROTOCOL.md) for service UUIDs, the command format, receipt
recovery, and the separate radio, OTA and PSK update protocols.

## 🧰 Configuration

Key constants in `main/main.c`:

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

## 📜 License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

### 2.8.8 radio control and review

The native Android app and standalone ESP firmware support authenticated transmit
power selection through **Device health → Radio settings**. Selectable levels range
from -12 through +9 dBm in 3 dB steps. Health reports the
saved target separately from the controller's advertising and connection power.
The radio configuration settings also apply to version 3.

Regression checks cover delayed Android RSSI callbacks, legacy radio migration,
invalid power values, authenticated packet vectors, all active connection handles,
and controller/storage failures with restoration of the previous power target.
See [the protocol](PROTOCOL.md#car-transmit-power-configuration-radio2-v288).

Useful hardware checks after updating the standalone firmware:

1. Compare +3, +6 and +9 dBm at fixed 2 m and 10 m positions, keeping phone/watch
   orientation and advertising intervals unchanged. Record five reconnect times
   and both RSSI directions per setting. Check first discovery after at least
   60 seconds idle too.
2. Restart the ESP and confirm the saved target and actual advertising/connection
   power in Device health. Reconnect phone and watch together to check both links.
3. Refresh health, close it immediately and press once; the command should remain
   responsive. Toggle phone Bluetooth off/on and verify recovery without an
   automatically repeated press.
4. Measure average current at the same supply point and voltage, with the same
   connected/idle state, for each power setting. Range and current improvements
   require measurements on the installed antenna and power supply.

For the 3.5.5 sleep diagnostics and comparison procedure, see the
[car build notes](ESP32-C3_Firmware/BUILD_NOTES.md).

### 2.8.10 connected and advertising power

Android and standalone firmware 2.8.10 expose two power selectors under
**Device health → Radio settings**:

- High power: the default for all connected phone/watch traffic, and advertising
  during the recent-activity window.
- Inactive advertising power: applies only to advertising after the shared
  inactivity deadline. Connected links always stay at the high setting.

The timer controls advertising intervals and advertising power together. Boot,
connection events, disconnects and authenticated activity restart its window;
health refreshes do not. OTA holds high advertising power as well. Existing fixed
power is preserved on upgrade; choose equal levels to keep it fixed.

Initial discovery still uses inactive advertising power after the deadline:
a passively scanning phone/watch cannot trigger a boost. Inactive power must
therefore be sufficient to discover the ESP from your usual approach distance.

For a quick check, choose high +9 dBm, inactive advertising +3 dBm and a 10-second
inactivity duration. Keep the phone connected, confirm both at +9 in Device health,
then Refresh after 10 seconds. Advertising should show +3 and the current
connection should still show +9. Press once and refresh promptly to confirm
advertising returns to +9. Repeat with phone and watch connected and verify
persistence after reboot. Restore your preferred inactivity duration afterwards.
