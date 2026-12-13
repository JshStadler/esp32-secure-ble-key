# Install Remote Key 3.0

**Update the controllers first, then the phone and watch.** Version 3 changes
the BLE commands on both ends. Plan for an interruption while the versions
differ. Keep a working physical remote and a copy of each device key available.
Finish any pending car key change before upgrading. Keep your old firmware
and clients together in case you need to revert.

The paths below are relative to the extracted release. `SHA256SUMS` lists
the files and their hashes. No private signing keys or device credentials
are supplied.

## 1. Car

For a provisioned ESP32-C3 with the dual-slot layout, signed OTA support and
the same firmware signing key, use the **existing** Android app's local
firmware picker. Select `Car/BLE-Car-Key-v3.0.0-signed-ota.bin` only. Keep
power stable throughout the transfer and for at least two minutes after
restart. The old app will lose authentication once the new image starts.
Use the new app in step 3 to verify the running version before retrying.

For USB recovery, a single-slot installation or a new board, read
[Car USB installation](ESP32-C3_Firmware/OTA_BOOTSTRAP.md). An installed
board keeps its key in NVS. **Do not erase flash or replace NVS on an
installed board.** A blank board needs separate provisioning.

## 2. Gate

Copy the entire [ESPHome configuration](ESPHome_Gate_Firmware/README.md)
to your ESPHome project, retaining the relative paths of the headers and
`components` directory. Keep your own `secrets.yaml` alongside the YAML.
Check the controller name, static address, board, pins and key slots against
your installation. The supplied YAML references both `ble_psk` and
`ble_psk2`. Use the existing values for active slots.

With ESPHome 2026.10.0, run these commands from the configuration directory
or use the ESPHome dashboard to validate and install.

```powershell
esphome config centurion-d5-evo-ble-v3.yaml
esphome run centurion-d5-evo-ble-v3.yaml
```

Choose the intended controller. Verify the diagnostic build string
`gate-ble-v3.0.0-receipts` after restart. The gate must be compiled locally
because its firmware embeds your deployment settings.

## 3. Phone

Install `Android/Remote-Key-v3.0.0.apk` over the current Remote Key release
without clearing app data. The AAB is for store distribution. On a fresh
install, grant Bluetooth access and add a Standalone device for Car and an
ESPHome device for Gate. Check the selected device and key for each card.
Saving a key and authenticating a device do not press the remote.

Open the car's device settings and refresh device health. Confirm firmware
`3.0.0` and **Validated** after startup. If the bootloader reverted to an
earlier version, use USB recovery or a compatible old client. Check that the
gate card shows the expected controller state.

## 4. Watch

The two Garmin apps can coexist. The `.iq` packages are for Connect IQ
distribution. For USB sideloading, copy only the matching model's `.prg`
files to `GARMIN/APPS` on the watch. For example, a Forerunner 265 takes
`Garmin/Car-fr265.prg` and `Garmin/Gate-fr265.prg`. Check the PSK setting
for each app and sync. The builds contain no usable default PSK. If your
sideload does not expose app settings, use a settings-capable Connect IQ
installation to provision the key.

## 5. Check each remote

1. Confirm the phone and watch connect to the intended controller. Check
   that opening the app and saving a key produce no output.
2. With a clear view of the device and room for it to operate, queue a
   press while disconnected. Cancel during the countdown. Reconnect and
   verify no delayed press occurs.
3. Test one deliberate press at a time. Verify a single physical response
   and compare the gate state or event log. Repeat from the other client.
4. A verified receipt means the controller accepted the output request.
   It does not prove that the car locked or that the gate finished moving.
   If the app shows an unconfirmed result, check the physical state before
   deciding whether to press again. Recovery only queries the original ID.

See [the protocol](PROTOCOL.md) for the recovery window and its limits.
