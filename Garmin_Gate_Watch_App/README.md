# BLE Gate Key 3.1

Use the [matching 3.1 firmware](../UPGRADE_V3.md). The two watch apps have
different application IDs and can be installed together. The shared handler
checks the signed result for the current device family, request and challenge.

Generate a press-only watch credential in the owner app under **Manage
access → Add device → Create a Garmin watch key**. Paste the complete key
into Garmin Connect or Connect IQ and sync. The owner PSK is reserved for
the owner phone. A missing or malformed watch key prevents scanning.
Revoke this entry on the controller if you lose the watch.

Use SELECT to press
or to cancel a queued request during the ten-second countdown. While the
watch is sending or checking a result, SELECT cannot start another press.
If confirmation fails, check the device before trying again. BACK exits.
MENU resets the cached pairing. The app closes after two minutes of inactivity.
