# Remote Key 3.1.1 review

Reviewed the car and gate firmware, shared access and authentication code,
Android app and widgets, and both Garmin builds. This is a source and build
review with simulated transactions. The remaining physical checks matter.

## Changes after review

- If a car notification goes missing, Garmin used to wait for a five-second
  timeout before reconnecting. It now reads the retained reply once after
  900 ms. The existing reply MAC must still verify. A late notification
  cannot start another operation while the read is outstanding. After a lost
  connection the first receipt check starts reconnecting after 400 ms.
- The two pairing codes now work as text or QR. A guest can return to the
  same request within three minutes after switching apps. The request key
  stays in memory. Compare all four groups of the request fingerprint with
  the intended person over a trusted channel before approving. A forwarded
  message alone does not identify them.
- The gate now fills a complete 16-byte challenge with the ESP random API
  on connection, as it does on authentication failure.

## Security boundaries

- The 33-byte packet and its 19-byte authenticated reply are identical for
  both clients. Only the framing varies with MTU. No owner PSK shortening
  is required. Use independent random owner keys. A weak password is a poor
  choice for a shared secret.
- A used challenge cannot authorize a second press. A fresh authenticated
  query can recover a receipt but cannot start a pulse. A missing result is
  still possible after a reboot. Check the physical state before pressing
  again. Receipts and last-use times stay in RAM.
- Authentication proves possession of a key. It cannot determine distance
  or guarantee when an undelivered command arrives on a still-valid session.
  A live relay can carry a genuine tap across a longer distance. Keep access
  deliberate. Never authorize entry from RSSI or a presence sensor alone.
- Every copy of an owner key has the same authority. Rotate it after a loss
  and inspect the guest list. Every copy of a guest key shares a single slot.
  Revocation covers that slot, including all copies. A press already accepted
  cannot be recalled. Restrict HA action access to trusted administrators.
  Protect physical flash, compiled gate binaries, backups and watch settings.
- Gate events now identify a credential slot. Update old event automations
  and review them before reusing a revoked slot.

## Verification

The Android release build passed 214 tests with no skips or failures. Lint
reported 89 warnings and no errors. The APK signer matches 2.8.23 and the
AAB signature verified. The local gate build used synthetic settings. The
deployed gate was separately validated and compiled in ESPHome with existing
secrets. Both Garmin packages and ten device programs passed signature
checks. The ESP32-C3 OTA signature verified with the project signing key.

Host checks covered command and reply authentication, replay, duplicate and
lost receipts, split writes, guest states, stale revisions, tampering,
persistence, provisioning, gate sessions, radio settings, button timers,
key updates and OTA health. No live press, car flash, Play release or physical
watch test was performed.

## Hardware acceptance

Follow [the installation and test guide](UPGRADE_V3.md). Measure cold and
cached connects separately, then measure ready tap to confirmed receipt.
Compare at similar range and radio conditions. Check median and slowest
attempts, disconnects, actual pulse count and current draw. Advertising
and radio power settings are unchanged. No latency or battery improvement
has been quantified on hardware.
