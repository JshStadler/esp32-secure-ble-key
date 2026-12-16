# BLE Gate Key 3.5.4

Unattended retries wait 1.5, 1.5, 3, 6, 12 and then 20 seconds. A tap
interrupts the wait. The two-minute inactivity window still applies.
An uncertain press only triggers a receipt query.

The bottom label shows the authenticated position or fault. A press receipt
confirms acceptance. Wait for the LED decoder to report motion or a final
position. The watch subscribes once per connection and uses no polling timer.
A missed initial push triggers one fallback read after half a second.
If status is missing after a firmware upgrade, reconnect and reset the cached
BLE pairing if necessary. Keep a copy of the named watch key.

Use the [3.5 controller firmware](../UPGRADE_V3.md). Both watch apps
can be installed together. Give each app its own press-only key.

In Home Assistant, unlock **Gate access** with the gate owner PSK.
Choose **Add device**, name the watch and choose **Generate active key**.

Copy all 37 characters of the generated key (including the prefix from
`RK01-` to `RK16-`) into **Connect IQ → BLE Gate Key → Settings**.
Save, sync the watch and reopen the app. Keep the owner PSK off the watch.
Adding a prefix to an owner PSK does not create a watch credential.

A missing or invalid key stops the app before Bluetooth scanning. If the
watch reports a key format error, replace the entire field. If the key
was lost, revoke that entry and issue another. Revoke access on the
controller if you lose the watch. Clearing the watch setting alone leaves
the credential active on the controller.

Use SELECT to press
or to cancel a queued request during the ten-second countdown. While the
watch is sending or checking a result, SELECT cannot start another press.
If confirmation fails, check the device before trying again. BACK exits.
MENU resets the cached pairing. The app closes after two minutes of inactivity.
