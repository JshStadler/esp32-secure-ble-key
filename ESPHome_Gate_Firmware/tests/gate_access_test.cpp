// Run the ESPHome action with a fake clock, action hook and volatile NVS.
#include <string>
#include <array>
#include <vector>
#include <map>
#include <iostream>
#include "ESPHome_Gate_Firmware/access_esp_v3.h"
#include "ESPHome_Gate_Firmware/gate_mac.h"
#include "ESPHome_Gate_Firmware/gate_state_v3.h"

struct Result : std::map<std::string, std::string> {
    void remove(const std::string &key) { erase(key); }
};
struct Hook {
    int changes = 0;
    void execute(int slot) {
        assert(slot == 7);
        changes++;
    }
} hook;
#define id(name) hook
static int64_t ticks = 1000;
static int64_t esp_timer_get_time() { return ticks; }
static void run(const std::string &packet, Result &root) {
#include "gate_access_under_test.inc"
}

static void check_gate_stream() {
    auto wire = std::vector<uint8_t>{160,1,2,3,4,5,6,7,217,208,237,8,130,246,248,201,52,41,100,228};
    uint8_t packet[33]{}, nonce[16]{}, reply[19]{}, next[16]{};
    for (int i=0; i<16; ++i) nonce[i]=i+16;
    key_history_t history{};
    const char *key = "RK01-0123456789abcdef0123456789abcdef";
    assert(key_unpack(packet, wire.data(), wire.size(), false, 0, nonce, &history, 100));
    assert(key_verify(gate_mac, key, "gate-live", packet, nonce));
    assert(!key_verify(gate_mac, key, "gate-main", packet, nonce));
    assert(key_reply(gate_mac, key, "gate-live", packet, nonce, 0x16, reply, next));
    const uint8_t expected[] = {211,53,22,218,34,148,177,144,224,241,118,71,204,166,177,229,103,156,245};
    assert(!memcmp(reply,expected,sizeof(reply)));
    GateStateStream stream;
    assert(stream.frame(gate_mac,key,0).empty());
    stream.begin(next);
    assert(stream.frame(gate_mac,key,8).empty());
    const std::vector<uint8_t> opening{0,0,1,203,237,69,207,34,196,61,251,83,5,181,36,86,155,138,9,194};
    assert(stream.frame(gate_mac,key,3) == opening);
    stream.serial=0xffffff;
    assert(stream.frame(gate_mac,key,1).empty());

}

int main() {
    check_gate_stream();
    rk_load();
    std::string packet;
    while (std::getline(std::cin, packet)) {
        if (packet == "wait") ticks += 31000000;
        Result root;
        run(packet, root);
        assert(root.size() == 1);
        std::cout << root.begin()->first << " " << root.begin()->second
                  << " " << hook.changes << std::endl;
    }
}
