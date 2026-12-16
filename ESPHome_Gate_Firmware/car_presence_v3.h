#pragma once
#include <array>
#include <cstdint>
#include <string>

// Input is restricted to public advertisements containing the Car service.
// No BLE client, credentials, output actions or writes to persistent storage.
class CarPresence {
 public:
  enum State { UNKNOWN, HOME, AWAY };
  enum ScanMode { IDLE, SHARED, PAUSED };
  // One sample per requested scan, independent of duplicate advertisements.
  struct Stats {
    unsigned hits{}, misses{}, interrupted{}, samples{};
    uint64_t first_ms{};
    int64_t rssi_sum{};
    int weakest{127};
    int mean_ms() const { return hits ? int(first_ms / hits) : -1; }
    int mean_rssi() const { return samples ? int(rssi_sum / samples) : 127; }
  };
  const Stats &stats(ScanMode mode) const { return stats_[mode == SHARED]; }

  static constexpr int64_t MISS_MS = 300000;
  static constexpr int64_t CONFIRM_MS = 90000;
  static constexpr int64_t PERIOD_MS = 12000;

  static bool valid(const std::string &mac) {
    if (mac.size() != 17 || mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF") return false;
    for (unsigned i=0; i<17; ++i) {
      const char c=mac[i];
      if (i%3 == 2 ? c != ':' : !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
  }

  void configure(std::string target, bool enabled) {
    for (auto &c : target) if (c >= 'a' && c <= 'f') c -= 'a'-'A';
    if (target == target_ && enabled == enabled_) return;
    const auto next_scan = resume_at_;
    *this = CarPresence{};
    resume_at_ = next_scan;
    target_ = target;
    enabled_ = enabled;
    valid_ = valid(target);
  }

  void enable(bool enabled) { if (enabled_ != enabled) configure(target_, enabled); }
  bool can_scan() const { return enabled_ && valid_; }
  // ESPHome's tracker counts outgoing BLE clients. Phones and watches are
  // incoming GATT server links, so use the gate's own session slots.
  static ScanMode mode(const std::array<uint16_t, 5> &connections,
                       const std::array<bool, 5> &authenticated,
                       const std::array<bool, 5> &closing) {
    ScanMode result = IDLE;
    for (unsigned i = 0; i < connections.size(); ++i) {
      if (connections[i] == 65535) continue;
      if (!authenticated[i] || closing[i]) return PAUSED;
      result = SHARED;
    }
    return result;
  }
  bool permitted(int64_t now, ScanMode mode) const {
    return can_scan() && mode != PAUSED && now >= resume_at_;
  }
  void pause(int64_t now, int64_t delay_ms = 8000) {
    if (now + delay_ms > resume_at_) resume_at_ = now + delay_ms;
    interrupt();
  }

  // In 0.625 ms controller units. Spread 500 ms of listening over two
  // seconds on a settled link, leaving gaps for connection events.
  static constexpr unsigned interval(ScanMode mode) { return mode == SHARED ? 56 : 160; }
  static constexpr unsigned window(ScanMode mode) { return mode == SHARED ? 14 : 160; }
  static constexpr unsigned seconds(ScanMode mode) { return mode == SHARED ? 2 : 1; }
  bool due(int64_t now, ScanMode mode = IDLE) {
    if (!permitted(now, mode) || now < next_) return false;
    next_ = now + PERIOD_MS;
    interrupt();  // No completion callback for the previous window.
    shared_ = mode == SHARED;
    requested_ = now;
    expected_ms_ = seconds(mode) * 1000;
    return true;
  }
  void complete(int64_t now) {
    const auto started = requested_;
    if (started < 0) return;
    if (now-started < expected_ms_-100 || now-started > expected_ms_+2000) {
      interrupt();
      return;
    }
    requested_ = -1;
    ++stats_[shared_].misses;
    last_scan_ = now;
    if (misses_ < MISS_MS/PERIOD_MS) ++misses_;
    // Without an initial confirmed sighting a bad address or poor range
    // cannot be distinguished from actual absence.
    if (confirmed_ && misses_ >= MISS_MS/PERIOD_MS && now-last_ >= MISS_MS) {
      state_ = AWAY;
      first_ = -1;
    }
  }
  void tick(int64_t now) {
    if (last_scan_ >= 0 && now - last_scan_ >= MISS_MS) {
      state_ = UNKNOWN;
      misses_ = 0;
      first_ = last_scan_ = -1;
    }
  }

  bool matches(const char *mac) const { return can_scan() && target_ == mac; }

  void observe(int64_t now, const char *mac, int rssi) {
    if (!matches(mac)) return;
    if (requested_ >= 0 && now >= requested_) {
      if (now - requested_ <= expected_ms_ + 2000) {
        auto &s = stats_[shared_];
        ++s.hits;
        s.first_ms += now - requested_;
        if (rssi >= -127 && rssi <= 20) {
          ++s.samples;
          s.rssi_sum += rssi;
          if (rssi < s.weakest) s.weakest = rssi;
        }
        requested_ = -1;  // Early stop is a successful scan.
      } else interrupt();
    }
    last_scan_ = now;
    if (first_ < 0 || now-first_ > CONFIRM_MS) first_ = now;
    else if (now-first_ >= 1000) {
      confirmed_ = true;
      state_ = HOME;
    }
    if (rssi >= -127 && rssi <= 20)
      signal_ = (last_ < 0 || now-last_ > CONFIRM_MS || signal_ == 127)
                  ? rssi : (3*signal_ + rssi)/4;
    last_ = now;
    misses_ = 0;
  }

  std::string status(bool allowed = false) const {
    if (!enabled_) return "Disabled";
    if (!valid_) return "Set car BLE address";
    if (!allowed) return "Paused";
    if (!confirmed_ && misses_ >= MISS_MS/PERIOD_MS) return "No car confirmed";
    return state_ == UNKNOWN ? "Checking" : "Monitoring";
  }
  State state() const { return state_; }
  int64_t last_seen() const { return last_; }
  int signal(int64_t now) const { return last_ >= 0 && now-last_ < CONFIRM_MS ? signal_ : 127; }

 private:
  void interrupt() {
    if (requested_ >= 0) ++stats_[shared_].interrupted;
    requested_ = -1;
  }
  Stats stats_[2]{};
  bool shared_{false};
  bool enabled_{false}, valid_{false}, confirmed_{false};
  std::string target_;
  State state_{UNKNOWN};
  int signal_{127};
  unsigned misses_{0};
  int expected_ms_{1000};
  int64_t resume_at_{15000}, requested_{-1}, next_{0}, last_scan_{-1};
  int64_t first_{-1}, last_{-1};
};

inline CarPresence car_monitor;
struct CarPacketCounts {
  unsigned total{}, address{}, service{}, accepted{};
};
inline CarPacketCounts car_packets;
