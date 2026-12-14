# Car BLE OTA bootstrap

## Install the 3.2 bootstrap over USB

See [the upgrade guide](../UPGRADE_V3.md) before changing the phone or watch.
Use a 4 MiB ESP32-C3 with the project's partition layout. Keep the original
firmware signing key private for later OTA builds. This project uses signed
updates and retains USB recovery.

### Existing board

From the extracted release's `Car` directory, put the ESP in download mode.
Replace `COMx` with its serial port. Use esptool 4.x and these four separate
segments to leave the existing NVS partition intact.

```powershell
esptool.py --chip esp32c3 --port COMx --baud 460800 write_flash `
  --flash_mode dio --flash_freq 80m --flash_size keep `
  0x00000 bootloader.bin `
  0x08000 partitions.bin `
  0x0f000 ota_data_initial.bin `
  0x20000 BLE-Car-Key-v3.2.0-signed-ota.bin
```

Do not erase all flash or use a merged image. Both can destroy the stored
key. A source build can also be installed from `ESP32-C3_Firmware` with
`platformio run --target upload` using the correct signing key.

### Blank board only

The signed application has no working fallback key. Generate a fresh random
32-character hexadecimal PSK in a password manager. From the release or
repository root, with Python 3.10+ on Windows, run the helper interactively.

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

Build normally, then select `.pio/build/esp32c3/firmware.bin` from the device's
**Settings > Update ESP firmware (.bin)** action in BLE Key. The app authenticates the
manifest, transfers sequential chunks, and the ESP verifies SHA-256 plus the
embedded RSA signature before changing boot slots. A failed or interrupted
transfer leaves the currently running slot intact.

The release copy intended for subsequent BLE OTA is
`Car/BLE-Car-Key-v3.2.0-signed-ota.bin`. Do not use the bootloader,
partition-table, or OTA-metadata binaries in the mobile OTA picker.

Reinstalling the same signed application image is supported and is a useful
end-to-end OTA test. It is written to the inactive OTA slot, verified, selected
for boot, and marked valid after a continuous minute of healthy BLE operation
following restart (v2.7.0+). Keep stable power throughout the transfer and this
validation period. Open **Settings > Device health and firmware version**, then
refresh after one minute to confirm both the running version and **Validated**
status. Health is fetched only on opening that view or pressing Refresh.
If the BLE host, advertising, or maintenance watchdog fails the probation,
rollback remains enabled; the probation deadline is two minutes. A second OTA
transfer is refused while the current image is pending validation.

Recent builds negotiate up to a 517-byte ATT MTU and request a 7.5-15 ms,
zero-latency connection while an OTA session is active. The Android client also
requests its high-throughput connection priority before sending `OTA:START` and
sizes chunks to the negotiated MTU. The first update from older firmware still
uses that firmware's 185-byte MTU, but benefits from the phone-side priority
request; later updates use both optimizations. Acknowledged writes remain in use
so a dropped or rejected chunk is detected rather than silently skipped.

If the signing key is lost, future BLE updates will be rejected. Because
hardware Secure Boot is not enabled, installing a new full USB bootstrap with
a new key remains the recovery path.
