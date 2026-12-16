#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>

// Keep the owner-only ESP-IDF field within Android's 32-character limit.
// This estimates time in automatic light sleep, not RF duty cycle or current.
static inline void sleep_trial_label(char out[33], const char *idf, bool enabled,
                                     uint64_t slept_us, uint64_t uptime_us) {
    if (!enabled || uptime_us < 1000 || slept_us > uptime_us) {
        snprintf(out, 33, "%.16s test LS n/a", idf);
        return;
    }
    // Scale to milliseconds before multiplying, even for a 64-bit uptime.
    uint16_t tenths = (uint16_t)((slept_us / 1000) * 1000 / (uptime_us / 1000));
    snprintf(out, 33, "%.16s test LS %u.%u%%", idf, tenths / 10, tenths % 10);
}
