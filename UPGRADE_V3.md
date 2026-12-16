# Install Remote Key 3.5

Use [the current releases](README.md#install) and keep a physical remote
available during installation. Finish any pending key change before updating.
Normal updates preserve the car and gate access lists and saved radio settings.

Keep a different private owner PSK for each controller in your password
manager. Anyone with a copy can restore owner access. If a key was shared,
change it and issue separate press-only credentials. Set the gate owner key
in `secrets.yaml`. Keep signing keys and device credentials out of Git.

## 1. Car

On a provisioned controller, check for updates in the car settings or choose
**Firmware updates → Update ESP firmware (.bin)** and select the
[signed 3.5.5 image](https://github.com/JshStadler/esp32-secure-ble-key/releases/download/firmware-v3.5.5/BLE-Car-Key-v3.5.5-signed-ota.bin).
Keep power stable through the transfer and for two minutes after restart.
Build `5ac3a9d482e1` already contains this update.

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
installation. Only `ble_psk` is used as the BLE owner key. See the [Home Assistant setup](ESPHome_Gate_Firmware/README.md).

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
`3.5.5` and **Validated** after OTA startup. A first USB flash may show
**Initial / USB installation**. Check the gate card for live position.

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

Install [BLE Car Key](Garmin_Watch_App/README.md) and
[BLE Gate Key](Garmin_Gate_Watch_App/README.md) through Connect IQ.
The two apps can coexist. Paste each generated credential into its
matching **Watch key** setting, save, sync and reopen the app.
Never enter the owner PSK. For USB sideloading use only the matching
model's `.prg` in `GARMIN/APPS`. The `.iq` package is for distribution.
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
