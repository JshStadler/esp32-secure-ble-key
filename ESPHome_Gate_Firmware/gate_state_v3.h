#pragma once
#include "key_v3.h"
#include <array>
#include <vector>

// Per-connection stream. ESPHome broadcasts a characteristic to all subscribers,
// so protect each frame separately. The seed is the first verified ACK's next nonce,
// independent of subsequent challenge reads and administrative traffic.
struct GateStateStream {
    std::array<uint8_t,16> seed{};
    uint32_t serial = 0;
    bool active = false;

    void begin(const uint8_t *next) {
        memcpy(seed.data(), next, seed.size());
        serial = 0;
        active = true;
    }
    std::vector<uint8_t> frame(key_mac_t mac, const char *key, uint8_t state) {
        if (!active || !key || !*key || state > 7 || serial >= 0xffffff) return {};
        ++serial;
        // Separate HMAC domains for the mask and the authenticated ciphertext.
        uint8_t input[28] = {'G','A','T','E','-','V','3',0};
        memcpy(input + 8, seed.data(), 16);
        for (int i=0; i<3; ++i) input[24+i] = uint8_t(serial >> (16-8*i));
        uint8_t tag[32];
        if (!mac(input, 27, key, tag)) return {};
        input[27] = state ^ tag[0];
        input[7] = 1;
        if (!mac(input, 28, key, tag)) return {};
        std::vector<uint8_t> out(20);
        memcpy(out.data(), input+24, 4);
        memcpy(out.data()+4, tag, 16);
        return out;
    }
};

inline std::array<GateStateStream,5> gate_streams{};
