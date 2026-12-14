// Run the ESPHome action with a fake clock, action hook and volatile NVS.
#include <string>
#include <array>
#include <vector>
#include <map>
#include <iostream>
#include "ESPHome_Gate_Firmware/access_esp_v3.h"
#include "ESPHome_Gate_Firmware/gate_mac.h"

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

int main() {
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
