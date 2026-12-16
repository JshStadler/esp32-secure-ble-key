# Install Remote Key 3.5

**Update the controllers first, then the phone and watch.** Version 3 changes
the BLE commands on both ends. Plan for an interruption while the versions
differ. Keep a working physical remote and a copy of each device key available.
Finish any pending car key change before upgrading. Keep your old firmware
and clients together in case you need to revert.

Use Gate 3.5 with Android and BLE Gate Key 3.5. Car 3.4.x and BLE Car Key 3.3.x still work.
Existing 3.1 and later named credentials survive normal firmware upgrades.
The two split-write characteristics have been removed. If a client has
cached the old service layout, reconnect and reset the pairing if needed.
Compact Android connections now include gate status. Owner management requires a larger MTU.

**Check who knows the old secret before upgrading.** The car's saved PSK
and the gate's `ble_psk` become their respective owner credentials. If either
was shared, including with a previous watch, generate separate random
32-character hex owner keys in your password manager. Change the Car PSK on
the car and app together using the existing Android app before upgrading if
available. Otherwise change it immediately after upgrading, before sharing
access. Set the private Gate owner key in `secrets.yaml` before compiling.
Remove old owner secrets from watches and other clients. Anyone with the
owner PSK can restore owner access.

The paths below are relative to the extracted release. `SHA256SUMS` lists
the files and their hashes. No private signing keys or device credentials
are supplied.

## 1. Car

If you run 3.5.x, check for updates in the car settings or choose
**Firmware updates → Update ESP firmware (.bin)** and select the
[signed 3.5.5 image](https://github.com/JshStadler/esp32-secure-ble-key/releases/download/firmware-v3.5.5/BLE-Car-Key-v3.5.5-signed-ota.bin).
Keep power stable through the transfer and for two minutes after restart.
Build `5ac3a9d482e1` already contains this update.

For migration from 2.x on a provisioned ESP32-C3 with the dual-slot layout, signed OTA support and
the same firmware signing key, use the **existing** Android app's local
firmware picker. Select `BLE-Car-Key-v3.5.5-signed-ota.bin` only. Keep
power stable throughout the transfer and for at least two minutes after
restart. The old app will lose authentication once the new image starts.
No phone or watch connection is needed for validation. The firmware checks
for a continuous healthy minute of local BLE operation and requests rollback
if validation has not succeeded by the two-minute check. Use the new app in
step 3 to verify the running version before retrying. A live health read of
2.x means the old firmware is running. Check the old app's event log for
the transfer result before assuming rollback.

For USB recovery, a single-slot installation or a new board, read
[Car USB installation](ESP32-C3_Firmware/OTA_BOOTSTRAP.md). An installed
board keeps its key in NVS. **Do not erase flash or replace NVS on an
installed board.** A blank board needs separate provisioning.

## 2. Gate

Copy the entire [ESPHome configuration](ESPHome_Gate_Firmware/README.md)
to your ESPHome project, retaining the relative paths of the headers and
`components` directory. Keep your own `secrets.yaml` alongside the YAML.
Set `car_ble_address` to the Car card’s Bluetooth address for optional passive
presence. Check the controller name, static address, board and pins against your
installation. Only `ble_psk` is used as the BLE owner key. The former
`ble_psk2` and other static guest slots are retired. Replace any pre-3.1 shared keys
through Manage access. Review any automations that used
the old event names. See the [Home Assistant setup](ESPHome_Gate_Firmware/README.md).

With ESPHome 2026.11.3, run these commands from the configuration directory
or use the ESPHome dashboard to validate and install.

```powershell
esphome config centurion-d5-evo-ble-v3.yaml
esphome run centurion-d5-evo-ble-v3.yaml
```

Choose the intended controller. Verify the diagnostic build string
`gate-ble-v3.5.4-live` after restart. The gate must be compiled locally
because its firmware embeds your deployment settings.

## 3. Phone

Update Play installations through the testing track. For a matching local signature,
install the matching release APK without clearing app data. The AAB is for store distribution. On a fresh
install, grant Bluetooth access and add a Standalone device for Car and an
ESPHome device for Gate. Check the selected device and key for each card.
Saving a key and authenticating a device do not press the remote.

Open the car's device settings and refresh device health. Confirm firmware
`3.4.x` and **Validated** after OTA startup. A first USB flash may show **Initial / USB installation**. If the bootloader reverted to an
earlier version, use USB recovery or a compatible old client. Check that the
gate card shows the expected controller state.

## 4. Share press access

Open the controller's settings on the owner's Android phone, tap **Manage
access**, confirm device authentication and tap **Add device**. Connect
within BLE range. A controller supports one recoverable owner PSK and 16
named guest slots. A slot is separate from the number of active connections.

- **Android phone** — On the guest phone, add the correct controller type
  and tap **Join with QR or text** in the initial PSK dialog. On the owner’s
  phone choose **Pair an Android phone** and name it. On both phones you can
  use **Scan QR** or **Copy pairing text** and paste the complete text into
  the other phone with **Use text**. Compare all four groups of the request
  fingerprint in person or over a trusted call before approving. Cancel if
  they differ. On the guest phone tap **Enter approval**, scan or paste the
  owner’s response and save. Both messages are public. No PSK is shared.
  If you switch apps on the guest phone, reopen Join for the same controller
  within three minutes of starting. A restart loses the request. Copy the
  approval before leaving the owner screen because it closes on backgrounding.
- **Garmin** — Choose **Create a Garmin watch key**, name the watch and
  approve. Save the complete 37-character key, including the `RKnn-` prefix,
  while shown. Issue a different key for each watch and controller.
- **Pending** saves the credential disabled. Finish the same QR exchange
  or watch setup, then approve the named entry when ready. A gate entry
  can also be approved in Home Assistant. Refresh or reconnect afterwards.
  An unknown nearby device cannot add itself to the list.

Tap an entry to rename, suspend, resume or permanently revoke it. Check the
controller's refreshed list after an interruption. If the key or approval
screen was lost after saving, revoke that entry and create a new one.
Last press times are held in RAM and reset at restart. Removing a phone
card, unpairing a watch or changing the owner PSK does not revoke other
credentials. Revoke unwanted entries explicitly. All copies of a guest
key share its permissions. Disconnecting cannot undo a pulse already sent.

**Lost owner phone** — Install Remote Key on a new phone, add the same
controller type, and enter the owner PSK from your password manager.
No other owner's approval is required. Rotate that owner PSK if the previous
phone is lost or compromised. For Car use **Change PSK on ESP and app**.
For Gate update `ble_psk` and reflash. Review the access list for unknown
entries. The car must be in Bluetooth range for changes to take effect.
There is no online password reset.

## 5. Install on Garmin

The two Garmin apps can coexist. The `.iq` packages are for Connect IQ
distribution. For USB sideloading, copy only the matching model's `.prg`
files to `GARMIN/APPS` on the watch. For example, a Forerunner 265 takes
`Garmin/Car-fr265.prg` and `Garmin/Gate-fr265.prg`. In Garmin Connect
or Connect IQ paste each generated watch key into its matching app's
**Watch key** setting, save, sync and reopen the app. Never enter the owner PSK.
If USB sideloading does not expose app settings, use a settings-capable
Connect IQ installation to provision the key.

## 6. Check each remote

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
5. Test suspension while the guest is connected. Verify the session ends
   and pressing is refused. Resume and reconnect. Revoke the test key,
   reboot the controller and confirm it stays revoked. Confirm the owner
   and other guests still work.
6. Compare cold and ready presses in **Logs → Diagnostics**. Check link,
   services, verified exchange and tap-to-result times on the same device
   and at the same distance. Check power separately on the installed board.

See [the protocol](PROTOCOL.md) for the recovery window and its limits.
