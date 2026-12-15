# Secure BLE Key protocol

## API 3.5

Car and Gate run the same transaction engine in
[key_v3.h](ESPHome_Gate_Firmware/key_v3.h). Version 3 replaces API 2 commands,
RCP1 and AUTH2. Upgrade both ends. Use a different randomly generated key on
each physical device. A binding distinguishes device families, not two
installations sharing a key.

| Device | Service UUID | Binding | Result delivery |
|---|---|---|---|
| Car | `a1b2c3d4-e5f6-7890-abcd-ef1234567890` | `car-main` | Notification or read |
| Gate | `b1b2c3d4-e5f6-7890-abcd-ef1234567890` | `gate-live` or legacy `gate-main` | Read |

The final byte identifies a characteristic within either service. On a new
connection Android reads `97`, a fresh 16-byte challenge followed by the ASCII
identity with `key3` and `access1`. Garmin reads the same initial challenge
directly from `91`. A reconnect recovering a press sends QUERY first.
Slot 0 uses the owner PSK. Slots 1–16 select one active guest credential
in constant time. The Garmin apps accept guest credentials only.

Each command uses one write with response. Use `9e` for [live Gate](#live-gate-status)
and `92` for Car or older Gate sessions. Android uses
the 33-byte request below at MTU 36 or above. Its PROVE and PRESS IDs are
a slot byte and 15 independent random bytes. It reads `93` for Gate or
subscribes to `93` on Car. A write callback cannot confirm the result.
The former `95` and `96` split characteristics have been removed.

### Compact commands

Garmin and Android at MTU 23–35 write a compact frame and read the signed
19-byte receipt on `93`. Command receipts require no notification subscription. This
fallback requires a successful MTU exchange on Android. A failed exchange
still follows the connection retry path.
Each step is a separate command. A cold tap requires setup and then PRESS.
The short proof cannot authorize a press or manage credentials. The PSK never travels over BLE.

| Command | Bytes on the wire | Canonical input for HMAC |
|---|---|---|
| Setup | `A0 OR (slot-1)` for guests or `C0` for owner, 7 random bytes, 12 tag bytes | Op `35`, ID = slot + the 7 random bytes + 8 zero bytes |
| PRESS | `34`, slot, 16 tag bytes | Op `32`, ID = slot + bytes 1–15 of the current verified ACK-derived challenge |
| QUERY | `B0 OR (slot-1)` for guests or `D0` for owner, 3 hint bytes, 16 tag bytes | Op `33`, entire original 16-byte PRESS ID |

The Android owner can use the fallback with the existing PSK. For slot
zero only, compact requests and replies use `car-main-press` or
`gate-main-press` as their HMAC binding. A compact tag cannot validate a
re-encoded full owner command. Controllers restrict compact links to
press, receipt and live gate status functions. Reconnect at a larger MTU for
owner features. Guest bindings are identical to Garmin's.

The 20-byte setup reserves 56 bits for a fresh independent client challenge
and 96 bits for the setup proof. This reduces the margins for spoofing setup
compared with the 120-bit random ID and 128-bit request tag in the full
protocol. A fake controller replaying one old exchange would need the client
to repeat its random challenge for that exchange. The controller still
generates a fresh 128-bit challenge, verifies a full 128-bit tag before
each press and authenticates every reply with 128 bits. A compact PRESS
requires a verified link for that exact slot. No setup frame can
trigger hardware. The signed opcode separates setup from other commands.

The client saves the exact PRESS ID across reconnects and MTU changes. For compact QUERY
on a fresh connection it sends three bytes of the ID starting at zero-based
offset `1 + (challenge[0] % 13)`. The controller requires one live match
for that slot, then verifies the MAC over the entire ID and new challenge.
Missing, expired or ambiguous hints fail closed. A reconnect may change
the hint offset. Failed recovery leaves the result uncertain and never
causes an automatic PRESS retry.

### Wire format

All fields below are raw bytes. Op and result are one byte each. Literal
strings use ASCII, keys use UTF-8 without a terminator, and 00 denotes a
single zero byte. Use the first 16 bytes of HMAC-SHA256 with the PSK,
except for the compact setup request which sends the first 12 bytes.

```text
op       = 31 PROVE | 32 PRESS | 33 QUERY | 35 COMPACT_PROVE (hex)
body     = 00 || binding || 00 || op || id[16] || nonce[16]
request  = op || id[16] || tag("BLEKEY-V3" || body)
reply    = D3 || op || result || tag("BLEKEY-V3-ACK" || body || result)
```

The table describes the low nibble for live Gate sessions and the entire byte otherwise.

| Result | Meaning |
|---|---|
| 0 | Unknown request, expired record or device reboot |
| 2 | Accepted by the remote output handler |
| 3 | Busy, no new press accepted |
| 5 | All receipt slots occupied, no press accepted |
| 6 | Device proof verified for this setup request |

The controller and client compute the full 32-byte HMAC for the reply.
Bytes 0–15 authenticate the reply. Bytes 16–31 become the next single-use
challenge, avoiding another read or notification. The client commits that
challenge only after the final ATT write callback and verifying the reply
for this exact request, result and prior challenge. Neither the PSK nor
the request tag is reused as a challenge. A failed verification replaces
the challenge with fresh randomness. Link loss discards the chain. A packet
captured on an earlier challenge cannot authenticate the next exchange.
A live relay remains possible. This protocol provides no distance proof.

### Access directory

The NVS registry is shared code in `access_v3.h` and `access_esp_v3.h`.
Guest HMAC keys are the full ASCII string `RKnn-` followed by 32 lowercase
hex digits, with the decimal slot padded to two digits. Never use this
format for the master PSK. Each guest can PROVE, PRESS and QUERY its own
receipts, and read Gate state. Only an authenticated owner session may
manage enrollment or use Car maintenance operations. The HA card uses
the same encrypted owner exchange with binding "gate-ha" over ESPHome's
encrypted remote_access action. Sending "challenge" returns a fresh 16-byte
nonce, replacing the previous HA challenge. It expires in 30 seconds and is
consumed before processing one correctly sized envelope. The request and
response are lowercase hex. The gate never sends a stored key back. The card
generates a random 128-bit guest secret and only shows it after verifying a
successful receipt. BLE and HA use separate challenges and a shared revision.

Owner changes use characteristic `9d` and AES-256-GCM. A write is followed
by a read and a fresh challenge read. All integers are little endian. Use
a new 12-byte client IV and a new session challenge for each exchange.
Management requires MTU ≥ 89. A long read can span multiple ATT responses.

```text
derive(label) = HMAC-SHA256(owner, ASCII(label) || 00 || binding || 00 || challenge[16] || clientIV[12])
body = operation || slot || revision[4] || paddedName[20] || guestHex[32]
packet = clientIV || GCM(derive("RK-ACCESS-1"), clientIV, body, emptyAAD)
list = result || revision[4] || 16 * (state || paddedName[20] || ageSeconds[4])
response = serverIV[12] || GCM(derive("RK-ACCESS-1-REPLY"), serverIV, list, packet)
```

GCM includes a 16-byte tag. The 86-byte request and 433-byte reply have
distinct keys. Unused fields are zero. List, grant, rename, suspend, enable,
revoke and invite use opcodes 0–6 respectively. Results 0–3 mean success,
stale revision, invalid change and storage failure. Entry states 0–3 mean
empty, active, suspended and pending. Age `ffffffff` means no press since
boot. The revision is randomized at startup and advanced after a successful
edit. It prevents stale writes. The challenge and authenticated encryption
protect against replay. Only changed slots are persisted. An unconfirmed
edit requires a fresh list read before retrying.

For in-person Android enrollment each phone generates an ephemeral P-256
key pair. The two QR codes exchange canonical public keys and controller
family. HKDF-SHA256 binds both messages and the approved slot. The first
16 output bytes form the guest secret, the other 16 key a confirmation MAC.
Compare the first eight SHA-256 bytes of the exact UTF-8 request, displayed
as four groups of hex digits, over an independent trusted channel. A copied
request is public and does not prove who sent it. The owner phone sends the new
credential to the controller in the encrypted grant. A watch receives a
random independent 128-bit secret through its masked Connect IQ setting.
A copied credential authorizes its holder until suspended or revoked.

### Recovery and limits

- Only an explicit tap creates a PRESS. PROVE and QUERY cannot activate an
  output. The normal path needs no receipt acknowledgement or polling.
- Each device keeps 64 records in volatile memory for 30 seconds from the
  initial reservation. A duplicate authenticated ID receives the original
  result. Neither duplicate requests nor queries extend the lifetime. A
  full table refuses additional presses without evicting live records.
  Both controllers scope records to the authenticated slot and clear its records on revocation.
- Compact clients read the retained result immediately. Full Android reads the retained
  car result after 900 ms if the notification is missing. After
  link loss Android and Garmin retain the request ID and send only QUERY with
  a fresh challenge. The confirmation window lasts 18 seconds from dispatch.
  Expiry, process death or a device reset can leave a press unconfirmed.
  There is no automatic retry of PRESS.
- Acceptance means the car pulse was started or the gate button handler
  invoked. The hardware can still fail. No lock sensor is inferred. Gate
  controller telemetry on `9b` requires an authenticated session and is a
  separate, unsigned reading. The scheme does not provide proximity proof,
  relay resistance or general BLE link encryption.
- Test vectors for both device families are generated by
  [tools/key_v3_test.py](tools/key_v3_test.py) and checked against the C
  engine. Android tests independently check the same packets.

### Live gate status

The gate advertises its usual service UUID. Clients discover the appended
characteristic `9e` (Android also checks `live1` in the identity). They write
commands there using binding `gate-live`, or `gate-live-press` for compact
owner access. The layout, verification and replay cache are shared with
`92`, which retains the old binding and receipt format for installed clients.

Read the same 19-byte receipt from `93`. The authenticated result byte is
`(state << 4) | result`. Verify the entire byte before accepting either part.
States 0–7 are Unknown, Closed, Open, Opening, Closing, Pillar override,
No mains and Low battery. Bit 7 is reserved. This snapshot is authenticated
but visible on an unencrypted link. It does not assert that a press moved the gate.

After the first exchange, enable notifications on `9e` once. A queued press
takes priority. In 3.5.1 the gate sends the subscribing connection a fresh
authenticated frame on CCCD enable. This covers changes since the first
receipt. Accept a valid frame even before the descriptor callback. If neither
a valid frame nor a newer signed receipt has arrived after 500 ms, read `9e`
once when idle. This also covers a 3.5.0 gate. The timer never holds the
command queue. The stream seed is
the next 16-byte challenge from the first verified setup or recovery reply.
Keep it stable through presses so updates racing a receipt remain verifiable.
Clear it on disconnect. The 20-byte frames use the connection's credential
and a strictly increasing 24-bit big-endian counter starting at one.

```text
mask = HMAC-SHA256(key, "GATE-V3" || 00 || seed || counter)[0]
body = counter || (state XOR mask)
frame = body || HMAC-SHA256(key, "GATE-V3" || 01 || seed || body)[0:16]
```

From 3.5.2 the gate sends one frame per subscribed, authenticated connection
on a state change. It checks the live session and key again before each send.
Disabling notifications or disconnecting clears the subscription. Earlier
firmware can deliver frames for other sessions. Ignore invalid tags,
other sessions, unknown codes, duplicates and old counters. Never wrap the counter.
Invalid frames do not advance it. State changes are advisory, with no relay
or permission effects. A missed notification can leave the last reading visible
until another change, a new receipt or a reconnect. The stream does not
refresh the idle deadline. No timing or proximity guarantee is implied.

Android treats only the live subscription and the one-time catch-up read as
optional. If either fails or its callback takes longer than 1.5 seconds,
button use continues on the authenticated link. Until a verified live frame
arrives, the card labels signed snapshots as last known. The next connection
tries the subscription again. Authentication, command receipts and maintenance
retain their normal failure handling.

## On-demand Car health (v2.7.0)

The existing read-only identity characteristic `a1b2c3d4-e5f6-7890-abcd-ef1234567897`
keeps its UUID and handle. Before authentication the challenge precedes
`blekey|3|car-main|car|press,ota1,psk2,health1,radio1,key3,access1,radio2,radio3,linkpower1`. On an authenticated, non-closing
owner connection, an explicit read appends comma-separated health fields to this
capability list. The two lines below are concatenated without a newline on the wire.

```text
,fw=3.1.1,build=012345abcdef,idf=v6.0.1,up=123,reset=power_on,ota=valid,heap=120000,minheap=100000,links=1,advrec=0,ghost=0
,fastmin=80,fastmax=160,slowmin=320,slowmax=640,idlesec=60,advmode=recent
```

`fw` is the running ESP app descriptor version, `build` is the first six bytes
of its ELF SHA-256 as hex, `up` is uptime in seconds, and memory values are bytes.
Recovery counters are RAM counters since boot. `reset` reports the ESP reset
reason; application-triggered software resets add a reason retained in RTC RAM
without writing flash. `ota` is `pending`, `valid`, `initial`, or `unknown`.
Advertising min/max values use 0.625ms BLE units, `idlesec` is seconds, and
`advmode` is `recent`, `inactive`, or `off` (all connection slots may be occupied).
Firmware v2.8.4 optionally appends `,rssi=-67`: the RSSI in dBm measured by the
ESP for **this authenticated connection**. A failed/unavailable controller
reading is omitted (127 is never a valid measurement). Android separately
requests connected RSSI from its own controller only when the health view is
opened/refreshed. The two directions are labelled explicitly; there is no
background RSSI polling. Older firmware remains readable without this field.
Health is a maximum 512-byte ASCII read; clients must support long reads if
the negotiated MTU is smaller. Unknown capabilities/fields can be ignored.

Android reads static identity before authentication during setup, then requests
the detailed snapshot only from the health view or its Refresh button. Health
reads do not press the remote or rotate its challenge. A stalled OTA session is aborted at the first maintenance check after 60 seconds without a successful chunk.

New firmware refuses another OTA START with `ERR:OTA_PROBATION` until its pending
image has passed the startup health check. The normal single-use OTA START
authentication is still required before returning this status.

## Car advertising configuration (radio1, v2.7.0)

Write to the existing OTA-control characteristic `...7898` on an authenticated
connection. Its properties and handle are unchanged. Configuration is:

```text
config = LE16(fast_min) || LE16(fast_max) || LE16(slow_min) ||
         LE16(slow_max) || LE16(idle_seconds)  # 10 bytes
transcript = ASCII("BLEKEY-RADIO1") || 0x00 || ASCII("car-main") ||
             0x00 || nonce[16] || config       # 49 bytes
packet = 0x04 || config || HMAC-SHA256(PSK, transcript)  # 43 bytes
```

The challenge rotates after each authenticated-session verification attempt.
All settings are authenticated, range-checked, and committed as one versioned
NVS blob before changing the live configuration. Intervals are 32-3200 units
(20-2000ms); min must not exceed max, inactive endpoints cannot be smaller than
their recent endpoints, and inactivity is 5-3600 seconds. Defaults are
80/160/320/640 units and 60 seconds. Invalid/missing stored settings fall back
to defaults without touching the PSK. Identical, already persisted settings
avoid another flash write.

The requesting connection receives `RADIO:OK` on the existing OTA status
characteristic, or `ERR:RADIO_AUTH`, `ERR:RADIO_RANGE`, `ERR:RADIO_SAVE`, or
`ERR:RADIO_BUSY` (OTA transfer/probation). A missing acknowledgement is an
uncertain outcome: never repeat the write automatically; read health to inspect
the actual values. After Save, Android explicitly reads them back. Saving
starts the recent-activity window and restarts advertising with the new values;
existing connections are retained. A host callout handles the inactive deadline.

## Car transmit power configuration (radio2, v2.8.8)

`radio2` extends `radio1` on the same OTA-control characteristic, without changing
GATT handles. Clients only use it when the ESP advertises the new capability.

```text
config2 = config[10] || signed_int8(tx_dbm)       # 11 bytes
transcript = ASCII("BLEKEY-RADIO2") || 0x00 || ASCII("car-main") ||
             0x00 || nonce[16] || config2        # 50 bytes
packet = 0x05 || config2 || HMAC-SHA256(PSK, transcript)  # 44 bytes, MTU >= 47
```

Allowed power levels are -12, -9, -6, -3, 0, +3, +6 and +9 dBm.
The full MAC covers the signed power byte and fresh challenge. Authentication,
nonce rotation, OTA exclusion, and failure limits are the same as radio1.
Legacy radio1 writes preserve the current power target.

Firmware applies and verifies default, advertising and every active connection's
controller power before committing the complete v2 configuration. A failure
restores the previous target to all affected links. `ERR:RADIO_APPLY` means the
controller rejected the update and the previous target was restored;
`ERR:RADIO_SAVE` means persistence failed and the previous target was restored.
`ERR:RADIO_RESTORE` means restoration also failed: inspect health and reconnect;
never assume the controller matches the saved target after this error.
Interval changes become active only after persistence succeeds. A missing
acknowledgement remains an uncertain outcome: reconnect and read health.

The `radio2` NVS record is version 2 plus the 11-byte config. Firmware falls back
to a valid legacy `radio1` record with +3 dBm when no valid v2 record exists.
It retains that legacy record for rollback, so a downgrade restores the older
intervals and fixed power rather than the newer radio settings. New connections
receive the saved target individually using their actual controller handle.

Authenticated health adds `txdbm` (saved target), `txadv` (controller advertising
power) and `txconn` (controller power for this connection), all in dBm. Failed
controller reads omit the actual field rather than reporting a placeholder.
These values are controller settings, not measured RF output or received RSSI.
The existing 512-byte health limit is unchanged.

## Recent and inactive advertising power (radio3, v2.8.10)

`radio3` adds a second signed power byte to radio2. No GATT handles change.
From 3.4.2, the factory and Android reset defaults are +9 dBm for both targets.
Existing stored settings still take precedence at boot.

```text
config3 = config[10] || signed_int8(recent_tx_dbm) || signed_int8(idle_tx_dbm)
transcript = ASCII("BLEKEY-RADIO3") || 0x00 || ASCII("car-main") ||
             0x00 || nonce[16] || config3        # 51 bytes
packet = 0x06 || config3 || HMAC-SHA256(PSK, transcript)  # 45 bytes, MTU >= 48
```

Both levels use the existing -12..+9 dBm / 3 dB step limits; inactive power must
not exceed recent power. Equal values keep fixed power. The two targets and
intervals are validated, authenticated and saved together in the version-3
`radio3` NVS blob. A valid radio2 configuration migrates with its existing fixed
power assigned to both targets. Radio1 migrates with both at +3 dBm. Older NVS
records remain available to downgraded firmware. Old radio1 writes preserve both
power targets; old radio2 writes deliberately select fixed power for both.

The default (non-advertising) controller power and each connected link always
use the configured high/recent target. Only advertising power follows the
existing recent-advertising deadline. Boot, successful/failed connection events, disconnects
and authenticated commands restart the window. The first exposed connection
event is its result; this cannot boost the initial advertising packet or first
connection exchange. A passively scanning phone/watch cannot trigger a boost.
Initial discovery after the idle deadline must therefore work at inactive power.
Health reads and ordinary link traffic do not extend the window.

Advertising may slow and use inactive power while one or more devices remain
connected; their connection power stays high. With all connection slots occupied,
there are no advertising packets to save power on, and every connected link stays
high. OTA transfer also holds advertising at recent power regardless of deadline.
Finishing/aborting OTA releases that hold; its authenticated traffic has refreshed
the shared deadline. No new RSSI polling or periodic advertising bursts are added.
A failed automatic transition attempts to restore high advertising power and
all high-power links, then retries at most once every five seconds on the existing
maintenance loop. Actual readback may differ from the intended mode after an error.

New health fields are `txidle` (saved inactive target) and `txmode`
(`recent`, `inactive`, or `update`) for advertising. `txdbm` is the saved high
connection/recent-advertising target; `txadv` / `txconn` are actual controller
readbacks. `linkpower1` announces that connected links always use the high target.
The earlier 2.8.9 radio3 implementation lacks this capability and also reduced
connected power; updated clients identify that older behavior and request an
upgrade. The radio3 packet and NVS format are unchanged.
A configuration save enters the recent window immediately. If saving fails,
firmware restores independent previous connection and advertising power levels.

## Car PSK2 (v2.6.0)

The identity characteristic advertises `psk2`. Updating a key requires an
authenticated connection and a fresh challenge. The old plaintext update
format is disabled.

```text
context(domain) = UTF8(domain) || 0x00 || UTF8("car-main") || 0x00 || nonce
encryption_key = HMAC-SHA256(old_PSK, context("BLEKEY-PSK2-ENC"))
receipt_key    = HMAC-SHA256(old_PSK, context("BLEKEY-PSK2-ACK"))
AAD            = context("BLEKEY-PSK2")
packet         = 0xA2 || random_IV[12] || AES-256-GCM(encryption_key, IV, new_PSK, AAD)
```

The GCM output is ciphertext followed by its 16-byte tag. New keys must be
32–128 UTF-8 bytes without NUL, contain at least eight distinct byte values,
and must not repeat a pattern of 1–16 bytes (including a partial final repeat).
Android checks replacements before transmission and the firmware checks the
decrypted key before saving. Fresh customized bootstrap keys use the same policy.
Use the random PSK generator: these checks reject obvious weaknesses but cannot
prove that a manually chosen key has enough entropy. Existing installed keys
still authenticate and can be imported or recovered using the original
1–128-byte format; this does not permit a weak new remote replacement.
Send the packet to the existing PSK-update
characteristic. The nonce rotates after verification. No key change occurs
unless GCM verification and persistent storage both succeed.

The per-connection status returns `PSK2:OK:<tag>` or `PSK2:FAIL:<tag>`.
The lowercase hex tag is HMAC-SHA256 with `receipt_key` over one byte
(`0x01` for persisted, `0x00` for failed), followed by SHA256 of the exact
packet. Clients update their saved key only after verifying an OK receipt.
Missing acknowledgement leaves the result uncertain; retain both keys until
the device key is confirmed. Other authenticated connections are revoked
after a successful change.

Clients serialize ATT requests and reconnect on missing callbacks. They never
automatically retransmit an unconfirmed press. Car and Gate expire sessions
that have not authenticated within 20 seconds, regardless of challenge reads.
