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
    running_ = false;
  }

  // Count only observed time with the scanner running. Controller downtime,
  // long stalls and connected sessions never count towards absence.
  void tick(int64_t now, bool running) {
    running = running && can_scan();
    if (running && running_ && now > tick_ && now - tick_ <= 4000)
      listened_ += now - (last_ > tick_ ? last_ : tick_);
    running_ = running;
    tick_ = now;
    if (last_scan_ >= 0 && now - last_scan_ >= MISS_MS) {
      state_ = UNKNOWN;
      listened_ = 0;
      first_ = -1;
      last_scan_ = -1;
    }
    if (running) last_scan_ = now;
    if (valid_ && running && listened_ >= MISS_MS) {
      state_ = AWAY;
      first_ = -1;
    }
  }

  void observe(int64_t now, const char *mac, int rssi) {
    if (!can_scan()) return;
    if (target_ != mac) return;
    last_scan_ = now;
    if (first_ < 0 || now-first_ > CONFIRM_MS) first_ = now;
    else if (now-first_ >= 1000) state_ = HOME;
    if (rssi >= -127 && rssi <= 20)
      signal_ = (last_ < 0 || now-last_ > CONFIRM_MS || signal_ == 127)
                  ? rssi : (3*signal_ + rssi)/4;
    last_ = now;
    listened_ = 0;
  }

  std::string status() const {
    if (!enabled_) return "Disabled";
    if (!valid_) return "Set car BLE address";
    if (!running_) return "Paused";
    return state_ == UNKNOWN ? "Checking" : "Monitoring";
  }
  State state() const { return state_; }
  int64_t last_seen() const { return last_; }
  int signal(int64_t now) const { return last_ >= 0 && now-last_ < CONFIRM_MS ? signal_ : 127; }

 private:
  bool enabled_{false}, valid_{false}, running_{false};
  std::string target_;
  State state_{UNKNOWN};
  int signal_{127};
  int64_t resume_at_{15000}, tick_{0}, last_scan_{-1}, listened_{0};
  int64_t first_{-1}, last_{-1};
};

inline CarPresence car_monitor;
