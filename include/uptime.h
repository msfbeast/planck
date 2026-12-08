#pragma once
#include <stdint.h>
#if defined(ESP_PLATFORM) || defined(ARDUINO_ARCH_ESP32)
#include <esp_timer.h>
#else
#include <chrono>
#endif

// Seconds since boot. millis() / 1000 wraps after ~49.7 days, which an always-on
// blocker reaches; the 64-bit esp_timer doesn't wrap in practice.
inline uint32_t uptimeSeconds() {
#if defined(ESP_PLATFORM) || defined(ARDUINO_ARCH_ESP32)
    return static_cast<uint32_t>(esp_timer_get_time() / 1000000ULL);
#else
    static const auto start = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - start).count();
    return static_cast<uint32_t>(elapsed > 0 ? elapsed : 0);
#endif
}
