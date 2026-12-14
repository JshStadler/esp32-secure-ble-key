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
        assert(key_verify(mac, key, v->binding, v->packet, nonce));
        assert(!key_verify(mac, "", v->binding, v->packet, nonce));
        assert(!key_verify(mac, key, "wrong", v->packet, nonce));
        assert(key_reply(mac, key, v->binding, v->packet, nonce, v->result, reply, next));
        assert(!memcmp(next, v->reply_mac+16, 16));
        assert(!key_verify(mac, key, v->binding, v->packet, next));
        assert(!memcmp(reply, v->reply, sizeof(reply)));
        if (v->packet[0] == KEY_PRESS) {
            uint8_t wire[18] = { KEY_COMPACT_PRESS, 7 };
            memcpy(wire+2, v->packet+17, 16);
            assert(!key_expand_press(packet, wire, false, 7, nonce));
            assert(!key_expand_press(packet, wire, true, 8, nonce));
            wire[1] = 0;
            assert(!key_expand_press(packet, wire, true, 0, nonce));
            wire[1] = 7;
            assert(key_expand_press(packet, wire, true, 7, nonce));
            assert(!memcmp(packet, v->packet, 33));
            assert(key_verify(mac, key, v->binding, packet, nonce));
            key_history_t receipts = {0};
            assert(key_execute(&receipts, 1, 7, packet, pulse, packet) == KEY_ACCEPTED);
            packet[0] = KEY_QUERY;
            assert(key_execute(&receipts, 2, 7, packet, pulse, packet) == KEY_ACCEPTED);
            assert(calls == 1);
            calls = 0;
            assert(key_expand_press(packet, wire, true, 7, next));
            assert(!key_verify(mac, key, v->binding, packet, next));
            for (int n = 0; n < 18; ++n) {
                wire[n] ^= 1;
                assert(!key_expand_press(packet, wire, true, 7, nonce) ||
                       !key_verify(mac, key, v->binding, packet, nonce));
                wire[n] ^= 1;
            }
        }
        for (int n = 0; n < 33; ++n) {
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
