#pragma once
#include <stdint.h>

// millis() wraps every ~49.7 days. Comparing deadlines through a signed difference stays
// correct across the wrap as long as intervals are shorter than ~24.8 days.

// True once `now` has reached or passed `deadlineMs`
inline bool millisReached(uint32_t now, uint32_t deadlineMs) {
    return static_cast<int32_t>(now - deadlineMs) >= 0;
}

// Longest pause / bypass window accepted from the API (keeps deadlines well inside the safe range)
static const uint32_t MAX_TIMER_DURATION_SEC = 7UL * 24UL * 60UL * 60UL;

inline uint32_t clampTimerDurationSec(uint32_t durationSec) {
    return durationSec > MAX_TIMER_DURATION_SEC ? MAX_TIMER_DURATION_SEC : durationSec;
}
