# Car firmware build and diagnostics

Use the [installation guide](../UPGRADE_V3.md) for mobile OTA and
[USB recovery](OTA_BOOTSTRAP.md) for initial setup or recovery.
Check the [signing requirements](../SIGNING_KEYS.md) before building.

## Building

Use a checkout without spaces in its path. Keep the sibling
`ESPHome_Gate_Firmware` directory for the shared protocol headers.
The PlatformIO platform `espressif32@7.0.1` supplies ESP-IDF 6.0.1.
Place the private firmware signing key at `ESP32-C3_Firmware/secure_boot_signing_key.pem`.
It must match the installed firmware for BLE updates.

From `ESP32-C3_Firmware`, run `pio run -e esp32c3`. The post-build step
signs `.pio/build/esp32c3/firmware.bin` and checks it fits the OTA slot.
If changing branches or sleep settings, back up any local overrides and
regenerate `sdkconfig.esp32c3` from `sdkconfig.defaults` in a clean build.

## Storage

The owner PSK lives in the `car_unlock` namespace under `psk`.
Keep NVS intact during updates. Erasing flash removes the credentials.
A generic signed application contains no working default owner key.
Use the [provisioning helper](../tools/provision_car.py) only for a blank
board as described in the USB guide.

## Power and sleep diagnostics

The C3 uses BLE controller sleep mode 1. It keeps the main crystal powered
during automatic light sleep for radio timing. The firmware checks the
required sleep configuration at compile time.

The button holds a no-light-sleep lock for its pulse. The radio settings,
authentication, OTA checks and advertising schedule are unchanged.
Car Health shows `test LS` on the ESP-IDF line using the existing owner read.
The percentage estimates cumulative time spent in automatic light sleep
since boot. It includes entry and exit overhead and may include brief rejected
attempts. It cannot measure radio sleep directly or determine battery draw.
`n/a` means no usable measurement. The counter lives in RAM and adds no timer.

### Comparing power and reception

1. Keep the previous signed OTA file and a physical key handy. Record a
   baseline with the car parked and antenna fixed. Compare the gate's changes
   in idle hits and misses over equal periods of at least 15 minutes.
2. In the car's settings, select **Firmware updates → Update ESP firmware (.bin)**.
   Keep the phone close and power stable. Check for version 3.5.5 and a
   validated OTA after the first couple of minutes.
3. Disconnect both clients and leave the car idle for 15 minutes. Reconnect,
   check LS, uptime, advertising recoveries and stale links. Test the first
   connection after idle with the phone and watch individually, then together.
   Check actual current with the same supply and radio settings on both builds.
4. If reliability worsens, install the stable signed file through the same
   picker. The automatic OTA check tests local BLE health and can pass even if
   remote connections are unreliable. If BLE is unreachable, use USB recovery.

## Debug builds

To enable serial logging during development:

1. In `platformio.ini`, uncomment `build_flags = -DDEBUG`.
2. In `sdkconfig.defaults`, change:
   - `# CONFIG_USJ_ENABLE_USB_SERIAL_JTAG is not set` →
     `CONFIG_USJ_ENABLE_USB_SERIAL_JTAG=y`
   - `CONFIG_ESP_CONSOLE_NONE=y` → `CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG=y`
   - `CONFIG_LOG_DEFAULT_LEVEL_NONE=y` → `CONFIG_LOG_DEFAULT_LEVEL_INFO=y`
   - Remove `CONFIG_LOG_MAXIMUM_EQUALS_DEFAULT=y` and add
     `CONFIG_LOG_MAXIMUM_LEVEL_DEBUG=y`
   - `CONFIG_BOOTLOADER_LOG_LEVEL_NONE=y` → `CONFIG_BOOTLOADER_LOG_LEVEL_INFO=y`
3. Back up and remove the generated `sdkconfig.esp32c3` so it regenerates from defaults. Do not burn
   USB/JTAG-disabling eFuses; the production setting only disables the runtime
   controller and always preserves ROM USB recovery.
4. Rebuild with `pio run -e esp32c3`
