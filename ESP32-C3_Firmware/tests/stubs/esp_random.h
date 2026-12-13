#pragma once
#include <stdint.h>
#include <stddef.h>
// Fixed IV for comparison against the independent AES-GCM vector.
static inline uint32_t esp_random(void) { return 42; }
static inline void esp_fill_random(void *out, size_t n) {
    for (size_t i=0; i<n; ++i) ((uint8_t *)out)[i]=(uint8_t)i;
}