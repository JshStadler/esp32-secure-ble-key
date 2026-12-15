#pragma once
#include <cstdint>
using esp_gatt_if_t = uint8_t;
constexpr int ESP_OK = 0, ESP_BT_STATUS_SUCCESS = 0;
enum esp_gatts_cb_event_t { ESP_GATTS_CONNECT_EVT, ESP_GATTS_DISCONNECT_EVT,
  ESP_GATTS_ADD_CHAR_EVT, ESP_GATTS_ADD_CHAR_DESCR_EVT, ESP_GATTS_WRITE_EVT };
constexpr int ESP_GATT_OK = 0, ESP_UUID_LEN_16 = 2, ESP_GATT_UUID_CHAR_CLIENT_CONFIG = 0x2902;
struct TestUuid { int len; struct { uint16_t uuid16; } uuid; };
namespace esphome::esp32_ble {
struct ESPBTUUID { static int from_uuid(int uuid) { return uuid; } };
}
inline int pushes = 0;
inline int deliveries[5]{};
inline uint16_t target_conn = 0, target_value = 0;
inline int esp_ble_gatts_send_indicate(esp_gatt_if_t, uint16_t conn, uint16_t attr,
                                       uint16_t len, uint8_t *data, bool ack) {
  if (!ack && len == 20 && conn < 5 && data[0] == 42 + conn) {
    ++pushes;
    ++deliveries[conn];
  }
  target_conn = conn;
  target_value = attr;
  return ESP_OK;
}
enum esp_gap_ble_cb_event_t { ESP_GAP_BLE_READ_RSSI_COMPLETE_EVT, OTHER_GAP_EVENT };
struct esp_ble_gatts_cb_param_t {
  struct { int status, char_uuid; uint16_t service_handle, attr_handle; } add_char{};
  struct { int status; TestUuid descr_uuid; uint16_t service_handle, attr_handle; } add_char_descr{};
  struct { uint16_t conn_id, handle, len, offset; bool is_prep; uint8_t value[2]; } write{};
  struct { uint16_t conn_id; uint8_t remote_bda[6]; } connect{};
  struct { uint16_t conn_id; } disconnect{};
};
struct esp_ble_gap_cb_param_t {
  struct { int status; int8_t rssi; uint8_t remote_addr[6]; } read_rssi_cmpl{};
};
extern int test_requests, test_enqueue_result;
inline int esp_ble_gap_read_rssi(uint8_t *) { ++test_requests; return test_enqueue_result; }
namespace esphome::esp32_ble_server {
class BLECharacteristic { public: int get_uuid() { return 158; } };
class BLEServer { public: esp_gatt_if_t get_gatts_if() { return 1; } };
}
