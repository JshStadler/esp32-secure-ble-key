#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Shared by ESP-IDF and ESPHome. All mutations run on the BLE handler's
 * serialized context. Request = op | id[16] | tag[16]. */
enum { KEY_PROVE = 0x31, KEY_PRESS = 0x32, KEY_QUERY = 0x33, KEY_COMPACT_PRESS = 0x34,
       KEY_COMPACT_PROVE = 0x35, KEY_REPLY = 0xd3 };
enum { KEY_UNKNOWN = 0, KEY_ACCEPTED = 2, KEY_BUSY = 3, KEY_FULL = 5, KEY_PROVED = 6 };
enum { KEY_SLOTS = 64, KEY_TTL_MS = 30000 };

typedef struct {
    uint8_t id[16], principal, result;
    int64_t created_ms;
} key_record_t;
typedef struct { key_record_t records[KEY_SLOTS]; } key_history_t;
typedef bool (*key_mac_t)(const uint8_t *, size_t, const char *, uint8_t *);

// Transport compression only. The canonical PRESS and ACK still authenticate
// the full 16-byte challenge, request ID, principal and device binding.
static inline bool key_expand_press(uint8_t out[33], const uint8_t wire[18],
                                    bool authenticated, uint8_t principal, const uint8_t nonce[16]) {
    if (!authenticated || wire[0] != KEY_COMPACT_PRESS || wire[1] != principal) return false;
    out[0] = KEY_PRESS;
    out[1] = principal;
    memcpy(out + 2, nonce + 1, 15);
    memcpy(out + 17, wire + 2, 16);
    return true;
}

// Compact sessions only authorize button commands, even for slot zero.
// Only a full-width owner transaction can enable privileged characteristics.
static inline bool key_full_owner(uint8_t principal, bool compact) {
    return principal == 0 && !compact;
}

// A receipt hint selects a candidate, never
// authorizes it. Require its entire ID and full MAC before returning a result.
static inline bool key_unpack(uint8_t out[33], const uint8_t *wire, size_t len,
                              bool authenticated, uint8_t principal, const uint8_t nonce[16],
                              const key_history_t *history, int64_t now) {
    if (len == 33) {
        if (wire[0] < KEY_PROVE || wire[0] > KEY_QUERY) return false;
        memcpy(out, wire, 33);
        return true;
    }
    if (len == 18) return key_expand_press(out, wire, authenticated, principal, nonce);
    if (len != 20) return false;
    // A0..AF and B0..BF are the original Garmin guest headers.
    // Only C0 and D0 address slot zero. Reject all other encodings.
    const bool owner = wire[0] == 0xc0 || wire[0] == 0xd0;
    const uint8_t slot = owner ? 0 : (wire[0] & 15) + 1;
    if (wire[0] == 0xc0 || (wire[0] & 0xf0) == 0xa0) {
        memset(out, 0, 33);
        out[0] = KEY_COMPACT_PROVE;
        out[1] = slot;
        memcpy(out + 2, wire + 1, 7);
        memcpy(out + 17, wire + 8, 12);
        return true;
    }
    if (wire[0] != 0xd0 && (wire[0] & 0xf0) != 0xb0) return false;
    // Vary the hint on reconnect so a collision need not persist.
    const size_t offset = 1 + nonce[0] % 13;
    const key_record_t *match = NULL;
    for (int i = 0; i < KEY_SLOTS; i++) {
        const key_record_t *r = &history->records[i];
        if (!r->result || r->principal != slot || now - r->created_ms >= KEY_TTL_MS ||
            memcmp(r->id + offset, wire + 1, 3)) continue;
        if (match) return false;
        match = r;
    }
    if (!match) return false;
    out[0] = KEY_QUERY;
    memcpy(out + 1, match->id, 16);
    memcpy(out + 17, wire + 4, 16);
    return true;
}

static inline bool key_tag(key_mac_t mac, const char *key, const char *binding,
                           const uint8_t request[33], const uint8_t nonce[16],
                           bool reply, uint8_t result, uint8_t tag[32]) {
    const char *domain = reply ? "BLEKEY-V3-ACK" : "BLEKEY-V3";
    uint8_t bytes[64];
    size_t n = strlen(domain) + 1, b = strlen(binding) + 1;
    if (!key || !key[0] || n + b + 34 > sizeof(bytes)) return false;
    memcpy(bytes, domain, n);
    memcpy(bytes + n, binding, b); n += b;
    memcpy(bytes + n, request, 17); n += 17;
    memcpy(bytes + n, nonce, 16); n += 16;
    if (reply) bytes[n++] = result;
    return mac(bytes, n, key, tag);
}

static inline bool key_verify(key_mac_t mac, const char *key, const char *binding,
                              const uint8_t request[33], const uint8_t nonce[16]) {
    uint8_t expected[32], diff = 0;
    const bool setup = request[0] == KEY_COMPACT_PROVE;
    if ((setup ? request[1] > 16 : (request[0] < KEY_PROVE || request[0] > KEY_QUERY)) ||
        !key_tag(mac, key, binding, request, nonce, false, 0, expected)) return false;
    // The shorter proof belongs exclusively to the non-actuating opcode.
    for (int i = 0; i < (setup ? 12 : 16); ++i) diff |= expected[i] ^ request[17 + i];
    return diff == 0;
}

static inline bool key_reply(key_mac_t mac, const char *key, const char *binding,
                             const uint8_t request[33], const uint8_t nonce[16],
                             uint8_t result, uint8_t reply[19], uint8_t next[16]) {
    uint8_t digest[32];
    if (!key_tag(mac, key, binding, request, nonce, true, result, digest)) return false;
    reply[0] = KEY_REPLY; reply[1] = request[0]; reply[2] = result;
    memcpy(reply + 3, digest, 16);
    // Commit the unused half only after authenticating this exact request.
    memcpy(next, digest + 16, 16);
    return true;
}

// A new holder of a recycled slot must not inherit the previous holder's receipts.
static inline void key_forget(key_history_t *history, uint8_t principal) {
    for (int i = 0; i < KEY_SLOTS; ++i) {
        if (history->records[i].principal == principal)
            memset(&history->records[i], 0, sizeof(history->records[i]));
    }
}

static inline bool key_history_active(const key_history_t *history, int64_t now) {
    for (int i = 0; i < KEY_SLOTS; ++i)
        if (history->records[i].result && now - history->records[i].created_ms < KEY_TTL_MS) return true;
    return false;
}

/* Only a new authenticated PRESS can reserve a record. Reserve before the
 * callback, never evict a live record and never extend the deadline on reads. */
typedef bool (*key_action_t)(void *);
static inline uint8_t key_execute(key_history_t *history, int64_t now, uint8_t principal,
                                  const uint8_t request[33], key_action_t action, void *context) {
    if (request[0] == KEY_PROVE || request[0] == KEY_COMPACT_PROVE) return KEY_PROVED;
    key_record_t *free_record = NULL;
    for (int i = 0; i < KEY_SLOTS; ++i) {
        key_record_t *r = &history->records[i];
        if (!r->result || now - r->created_ms >= KEY_TTL_MS) {
            if (!free_record) free_record = r;
        } else if (r->principal == principal && memcmp(r->id, request + 1, 16) == 0) {
            return r->result;
        }
    }
    if (request[0] != KEY_PRESS) return KEY_UNKNOWN;
    if (!free_record) return KEY_FULL;
    memcpy(free_record->id, request + 1, 16);
    free_record->principal = principal;
    free_record->created_ms = now;
    free_record->result = KEY_BUSY;
    if (action(context)) free_record->result = KEY_ACCEPTED;
    return free_record->result;
}
