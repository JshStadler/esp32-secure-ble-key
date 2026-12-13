# BLE Gate Key 3.0

Use the [matching 3.0 firmware](../UPGRADE_V3.md). The two watch apps have
different application IDs and can be installed together. The shared handler
checks the signed result for the current device family, request and challenge.

Set the Gate device PSK in the masked app settings in Garmin Connect or
Connect IQ and sync. A missing PSK prevents scanning. Use SELECT to press
or to cancel a queued request during the ten-second countdown. While the
watch is sending or checking a result, SELECT cannot start another press.
If confirmation fails, check the device before trying again. BACK exits.
MENU resets the cached pairing. The app closes after two minutes of inactivity.
