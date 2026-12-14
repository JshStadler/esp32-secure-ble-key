#include <assert.h>
#include <stdio.h>
#include "ESPHome_Gate_Firmware/key_v3.h"

typedef struct {
    const char *binding;
    uint8_t result, req[64], ack[64], request_mac[32], reply_mac[32];
    size_t request_len, reply_len;
    uint8_t packet[33], reply[19];
} vector_t;
static const vector_t vectors[] = {
#include "key_vectors.inc"
};
static const vector_t *v;

static bool mac(const uint8_t *data, size_t len, const char *key, uint8_t *out) {
    if (strcmp(key, "synthetic-review-key")) return false;
    if (len == v->request_len && !memcmp(data, v->req, len)) memcpy(out, v->request_mac, 32);
    else if (len == v->reply_len && !memcmp(data, v->ack, len)) memcpy(out, v->reply_mac, 32);
    else return false;
    return true;
}

static int calls;
static bool pulse(void *allowed) { calls++; return allowed != NULL; }

int main(void) {
    uint8_t nonce[16], reply[19], next[16], packet[33];
    const char *key = "synthetic-review-key";
    for (int i = 0; i < 16; ++i) nonce[i] = i + 16;
    for (size_t i = 0; i < sizeof(vectors)/sizeof(*v); ++i) {
        v = &vectors[i];
        const uint8_t slot = v->packet[1];
        assert(!key_full_owner(slot, true));
        assert(key_full_owner(slot, false) == (slot == 0));
        assert(key_verify(mac, key, v->binding, v->packet, nonce));
        assert(!key_verify(mac, "", v->binding, v->packet, nonce));
        assert(!key_verify(mac, key, "wrong", v->packet, nonce));
        if (strstr(v->binding, "-press")) {
            assert(!key_verify(mac, key, "car-main", v->packet, nonce));
            assert(!key_verify(mac, key, "gate-main", v->packet, nonce));
        }
        assert(key_reply(mac, key, v->binding, v->packet, nonce, v->result, reply, next));
        assert(!memcmp(next, v->reply_mac+16, 16));
        assert(!key_verify(mac, key, v->binding, v->packet, next));
        assert(!memcmp(reply, v->reply, sizeof(reply)));
        key_history_t db = {0};
        if (v->packet[0] == KEY_COMPACT_PROVE) {
            // The highest guest slot must not wrap to owner. Setup is
            // domain separated from full PROVE and every actuating command.
            uint8_t wire[20] = {slot ? 0xaf : 0xc0,1,2,3,4,5,6,7};
            memcpy(wire+8, v->packet+17, 12);
            assert(!key_unpack(packet, v->packet, 33, false, 0, nonce, &db, 0));
            assert(key_unpack(packet, wire, 20, false, 0, nonce, &db, 0));
            assert(packet[1] == slot && !memcmp(packet, v->packet, 29));
            assert(key_verify(mac, key, v->binding, packet, nonce));
            assert(!key_verify(mac, key, v->binding, packet, next));
            assert(key_execute(&db, 0, slot, packet, pulse, packet) == KEY_PROVED);
            assert(!calls && !key_history_active(&db, 0));
            assert(key_reply(mac, key, v->binding, packet, nonce, KEY_PROVED, reply, next));
            assert(!memcmp(reply, v->reply, 19));
            packet[0] = KEY_PRESS;
            assert(!key_verify(mac, key, v->binding, packet, nonce));
            for (int n = 0; n < 20; n++) {
                wire[n] ^= 1;
                assert(!key_unpack(packet, wire, 20, false, 0, nonce, &db, 0) ||
                       !key_verify(mac, key, v->binding, packet, nonce));
                wire[n] ^= 1;
            }
            for (int len = 0; len < 20; ++len)
                assert(!key_unpack(packet, wire, len, false, 0, nonce, &db, 0));
        } else {
            assert(key_unpack(packet, v->packet, 33, false, 0, nonce, &db, 0));
            assert(!memcmp(packet, v->packet, 33));
        }
        if (v->packet[0] == KEY_QUERY && v->result == KEY_ACCEPTED) {
            uint8_t wire[20] = {slot ? 0xb6 : 0xd0};
            memcpy(wire+1, v->packet+2+nonce[0]%13, 3);
            memcpy(wire+4, v->packet+17, 16);
            assert(!key_unpack(packet, wire, 20, false, 0, nonce, &db, 0));
            packet[0] = KEY_PRESS;
            memcpy(packet+1, v->packet+1, 16);
            assert(key_execute(&db, 0, slot, packet, pulse, packet) == KEY_ACCEPTED);
            assert(key_unpack(packet, wire, 20, false, 0, nonce, &db, 1));
            assert(!memcmp(packet, v->packet, 33));
            assert(key_verify(mac, key, v->binding, packet, nonce));
            assert(!key_verify(mac, key, v->binding, packet, next));
            assert(key_execute(&db, 1, slot, packet, pulse, packet) == KEY_ACCEPTED);
            assert(calls == 1);
            calls = 0;
            for (int n = 0; n < 20; ++n) {
                wire[n] ^= 1;
                assert(!key_unpack(packet, wire, 20, false, 0, nonce, &db, 1) ||
                       !key_verify(mac, key, v->binding, packet, nonce));
                wire[n] ^= 1;
            }
            assert(!key_unpack(packet, wire, 20, false, 0, nonce, &db, KEY_TTL_MS));
            db.records[1] = db.records[0];
            db.records[1].id[1] ^= 1;
            assert(!key_unpack(packet, wire, 20, false, 0, nonce, &db, 2));
            key_forget(&db, slot);
            assert(!key_unpack(packet, wire, 20, false, 0, nonce, &db, 3));
        }
        if (v->packet[0] == KEY_PRESS) {
            uint8_t wire[18] = { KEY_COMPACT_PRESS, slot };
            memcpy(wire+2, v->packet+17, 16);
            assert(!key_expand_press(packet, wire, false, slot, nonce));
            assert(!key_expand_press(packet, wire, true, 8, nonce));
            wire[1] = slot ? 0 : 7;
            assert(key_expand_press(packet, wire, true, wire[1], nonce));
            assert(!key_verify(mac, key, v->binding, packet, nonce));
            wire[1] = slot;
            assert(key_unpack(packet, wire, 18, true, slot, nonce, &db, 0));
            assert(!memcmp(packet, v->packet, 33));
            assert(key_verify(mac, key, v->binding, packet, nonce));
            key_history_t receipts = {0};
            assert(key_execute(&receipts, 1, slot, packet, pulse, packet) == KEY_ACCEPTED);
            packet[0] = KEY_QUERY;
            assert(key_execute(&receipts, 2, slot, packet, pulse, packet) == KEY_ACCEPTED);
            assert(calls == 1);
            calls = 0;
            assert(key_expand_press(packet, wire, true, slot, next));
            assert(!key_verify(mac, key, v->binding, packet, next));
            for (int n = 0; n < 18; ++n) {
                wire[n] ^= 1;
                assert(!key_expand_press(packet, wire, true, slot, nonce) ||
                       !key_verify(mac, key, v->binding, packet, nonce));
                wire[n] ^= 1;
            }
        }
        for (int n = 0; n < (v->packet[0] == KEY_COMPACT_PROVE ? 29 : 33); ++n) {
            memcpy(packet, v->packet, 33);
            packet[n] ^= 1;
            assert(!key_verify(mac, key, v->binding, packet, nonce));
        }
    }
    key_history_t history = {0};
    memset(packet, 0, 33);
    packet[0] = KEY_PROVE;
    assert(key_execute(&history, 0, 0, packet, pulse, packet) == KEY_PROVED && calls == 0);
    packet[0] = KEY_PRESS;
    assert(key_execute(&history, 0, 0, packet, pulse, packet) == KEY_ACCEPTED);
    assert(key_execute(&history, 1, 0, packet, pulse, packet) == KEY_ACCEPTED && calls == 1);
    packet[0] = KEY_QUERY;
    assert(key_execute(&history, 2, 1, packet, pulse, packet) == KEY_UNKNOWN);
    assert(key_execute(&history, 29999, 0, packet, pulse, packet) == KEY_ACCEPTED);
    assert(key_execute(&history, 30000, 0, packet, pulse, packet) == KEY_UNKNOWN && calls == 1);
    assert(!key_history_active(&history, 30000));
    packet[0] = KEY_PRESS;
    for (int i = 0; i < KEY_SLOTS; i++) {
        packet[1] = i;
        assert(key_execute(&history, 31000, 0, packet, pulse, NULL) == KEY_BUSY);
        assert(key_execute(&history, 32000, 0, packet, pulse, packet) == KEY_BUSY);
    }
    packet[1] = KEY_SLOTS;
    assert(key_execute(&history, 33000, 0, packet, pulse, packet) == KEY_FULL);
    assert(calls == KEY_SLOTS + 1 && key_history_active(&history, 33000));
    key_forget(&history, 0);
    assert(!key_history_active(&history, 32000));
    packet[0] = KEY_QUERY;
    packet[1] = 0;
    assert(key_execute(&history, 32000, 0, packet, pulse, packet) == KEY_UNKNOWN);
    puts("v3 request, reply, history and recovery checks passed");
    return 0;
}
