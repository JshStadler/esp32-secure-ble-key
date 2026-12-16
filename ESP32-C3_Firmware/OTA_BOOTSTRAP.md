# Car BLE OTA bootstrap

## Install over USB

For a provisioned controller that accepts signed OTA updates, use
[Remote Key](../UPGRADE_V3.md#1-car) instead. The GitHub OTA download
contains only the signed application and a checksum file.

For a new board or USB recovery, use a 4 MiB ESP32-C3 with the project
partition layout. Follow the [build instructions](BUILD_NOTES.md) and
open `ESP32-C3_Firmware/.pio/build/esp32c3/`. Use the four binaries from
that same signed build. Keep the signing key private for later OTA builds.

### Existing board

Put the ESP in download mode. Replace `COMx` with its serial port. Use esptool 4.x and these four separate
segments to leave the existing NVS partition intact.

```powershell
esptool.py --chip esp32c3 --port COMx --baud 460800 write_flash `
  --flash_mode dio --flash_freq 80m --flash_size keep `
  0x00000 bootloader.bin `
  0x08000 partitions.bin `
  0x0f000 ota_data_initial.bin `
  0x20000 firmware.bin
```

Do not erase all flash or use a merged image. Both can destroy the stored
key. A source build can also be installed from `ESP32-C3_Firmware` with
`platformio run --target upload` using the correct signing key.

### Blank board only

The signed application has no working fallback key. Generate a fresh random
32-character hexadecimal PSK in a password manager. From the repository root, with Python 3.10+ on Windows, run the helper interactively.

```powershell
py -m pip install esp-idf-nvs-partition-gen==0.4.0
py tools/provision_car.py "$env:LOCALAPPDATA\car-private-nvs.bin"
```

Enter the key at the hidden prompts. This creates a **plaintext** partition
file outside the project. Keep it private. For this blank board only, insert
the following additional line between `partitions.bin` and `ota_data_initial.bin`
in the USB command above.

```powershell
  0x09000 "$env:LOCALAPPDATA\car-private-nvs.bin" `
```

Reset the board and save the identical owner PSK only in the owner app. Remove
the private image when finished. Never include it in a release or commit.

## Partition layout

The device requires at least 4 MiB of flash. Offsets and sizes come from
`partitions_ota.csv`:

| Partition | Type/subtype | Start | Size | End | Notes |
|---|---|---:|---:|---:|---|
| `nvs` | data/nvs | `0x09000` | `0x06000` (24 KiB) | `0x0efff` | PSK and BLE/NVS state; preserve during migration |
| `otadata` | data/ota | `0x0f000` | `0x02000` (8 KiB) | `0x10fff` | Active OTA slot metadata |
| `phy_init` | data/phy | `0x11000` | `0x01000` (4 KiB) | `0x11fff` | PHY calibration data |
| `ota_0` | app/ota_0 | `0x20000` | `0x1e0000` (1,920 KiB) | `0x1fffff` | Initial and alternating application slot |
| `ota_1` | app/ota_1 | `0x200000` | `0x1e0000` (1,920 KiB) | `0x3dffff` | Alternating BLE-OTA application slot |

## Later BLE updates

Use the app's firmware checker or select the signed application file
with **Firmware updates → Update ESP firmware (.bin)**. Never select
the bootloader, partition table or OTA metadata in the mobile picker.
The app authenticates the manifest and writes sequential chunks to
the inactive slot. The ESP verifies the digest and signature before
switching slots. A failed transfer leaves the running slot intact.

Keep power stable through transfer and for two minutes after restart.
Confirm the running build and **Validated** in Car Health. The controller
requires a continuous minute of healthy BLE operation and refuses another
update during probation. If the startup checks fail, rollback stays enabled.

If the signing key is lost, future BLE updates will be rejected. Because
hardware Secure Boot is not enabled, installing a new full USB bootstrap with
a new key remains the recovery path.
