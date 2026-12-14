#pragma once
#include <cstdint>
#include <string>

// Input is restricted to public advertisements containing the Car service.
// No BLE client, credentials, output actions or writes to persistent storage.
class CarPresence {
 public:
  enum State { UNKNOWN, HOME, AWAY };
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
  bool permitted(int64_t now, bool connected) const {
    return can_scan() && !connected && now >= resume_at_;
  }
  void pause(int64_t now) {
    resume_at_ = now + 8000;
    requested_ = -1;
  }

  // One second of continuous passive listening every twelve seconds.
  // Never charge interrupted or missing scan cycles against the car.
  bool due(int64_t now) {
    if (!permitted(now, false) || now < next_) return false;
    next_ = now + PERIOD_MS;
    requested_ = now;
    return true;
  }
  void complete(int64_t now) {
    const auto started = requested_;
    requested_ = -1;
    if (started < 0 || now-started < 900 || now-started > 3000) return;
    last_scan_ = now;
    if (last_ >= started) return;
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
  bool enabled_{false}, valid_{false}, confirmed_{false};
  std::string target_;
  State state_{UNKNOWN};
  int signal_{127};
  unsigned misses_{0};
  int64_t resume_at_{15000}, requested_{-1}, next_{0}, last_scan_{-1};
  int64_t first_{-1}, last_{-1};
};

inline CarPresence car_monitor;
struct CarPacketCounts {
  unsigned total{}, address{}, service{}, accepted{};
};
inline CarPacketCounts car_packets;
