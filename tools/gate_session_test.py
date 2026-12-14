"""Exercise the actual YAML session guards without gate hardware or credentials."""
from pathlib import Path
import re
import textwrap
from uuid import UUID

source = Path("ESPHome_Gate_Firmware/centurion-d5-evo-ble-v3.yaml").read_text()
handlers = []
for name in ("gate_ble_command", "gate_ble_command_part1", "gate_ble_command_part2"):
    start = source.index("        - id: " + name + "\n")
    start = source.index("              - lambda: |-\n", start) + len("              - lambda: |-\n")
    end = source.index("\n                  if (x.size()", start)
    if name == "gate_ble_command":
        end = source.index("\n                  id(gate_ble_split_pending)", start)
    guard = textwrap.dedent(source[source.index("                  int slot", start):end])
    handlers.append(f"static void {name}(uint16_t id) {{\n{guard}\n    accepted++;\n}}\n")
Path("gate_session_under_test.inc").write_text("\n".join(handlers))

# Passive scans cannot see scan-response-only fields. Verify that the filter
# uses the actual advertised service and address type from the car firmware.
car = Path("ESP32-C3_Firmware/main/main.c").read_text()
car_uuid = car.split("static const ble_uuid128_t service_uuid =", 1)[1].split(";", 1)[0]
wire = bytes(int(b, 16) for b in re.findall(r"0x[0-9a-fA-F]{2}", car_uuid))
assert len(wire) == 16
tracker = source.split("\nesp32_ble_tracker:\n", 1)[1].split("\nexternal_components:", 1)[0]
assert 'ESPBTUUID::from_raw("' + str(UUID(bytes=wire[::-1])) + '")' in tracker
assert "fields.uuids128 = &service_uuid;" in car.split("ble_gap_adv_set_fields(&fields)")[0]
assert "ble_gap_adv_start(BLE_OWN_ADDR_PUBLIC," in car
assert "BLE_ADDR_TYPE_PUBLIC" in tracker and "active: false" in tracker
assert "continuous: false" in tracker and "on_scan_end:" in tracker
assert "button_" not in tracker and "relay_" not in tracker
print("Passive presence filter matches the public car advertisement")

# Run this helper before compiling gate_access_test.cpp. Substitute only
# the synthetic owner fixture, leaving the action itself intact.
action = source.split("    - action: remote_access", 1)[1].split("\nota:", 1)[0]
body = action.split("data: !lambda |-\n", 1)[1]
assert body.count("${gate_owner}") == 1
Path("gate_access_under_test.inc").write_text(textwrap.dedent(body).replace("${gate_owner}", "owner-test"))
