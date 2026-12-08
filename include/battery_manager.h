#pragma once
#include <Arduino.h>
#include <atomic>
#include "config.h"

class BatteryManager {
public:
    static BatteryManager& instance();

    void begin();
    
    // Voltage in Volts (e.g., 3.85V)
    float getVoltage();
    
    // Battery percentage 0 - 100%
    int getPercentage();
    
    // True if battery appears connected (voltage >= 1.5V)
    bool isBatteryConnected();

    // Low power mode configuration (160MHz CPU + lower TX power + Home STA modem sleep)
    void setLowPowerMode(bool enable);
    bool isLowPowerMode() const { return _lowPowerEnabled.load(std::memory_order_relaxed); }

    // Re-applies the configured Wi-Fi TX power cap after Wi-Fi mode/init changes
    void applyTxPower();

private:
    BatteryManager();
    float sampleVoltageRaw();
    bool probePinConnected();
    static int voltageToPercentage(float voltage);

    std::atomic<bool> _lowPowerEnabled{false};
    uint32_t _lastReadMs = 0;
    float _cachedVoltage = 0.0f;
    float _smoothedVoltage = 0.0f;
    bool _hasSmoothedSample = false;
    bool _batteryConnected = false;
    int _cachedPercent = 0;
};
