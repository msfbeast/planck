#include "battery_manager.h"
#include <esp_wifi.h>
#include <esp_pm.h>

#ifndef BATTERY_CALIBRATION_FACTOR
#define BATTERY_CALIBRATION_FACTOR 1.0f
#endif

namespace {
struct LipoSocPoint {
    float voltage;
    int percent;
};

// Piecewise-linear LiPo open-circuit SoC curve (respects BATTERY_MIN_V / BATTERY_MAX_V)
static const LipoSocPoint LIPO_SOC_TABLE[] = {
    { 4.20f, 100 },
    { 4.15f,  95 },
    { 4.11f,  90 },
    { 4.08f,  85 },
    { 4.02f,  80 },
    { 3.98f,  75 },
    { 3.95f,  70 },
    { 3.91f,  65 },
    { 3.87f,  60 },
    { 3.85f,  55 },
    { 3.84f,  50 },
    { 3.82f,  45 },
    { 3.80f,  40 },
    { 3.79f,  35 },
    { 3.77f,  30 },
    { 3.75f,  25 },
    { 3.73f,  20 },
    { 3.71f,  15 },
    { 3.69f,  10 },
    { 3.61f,   5 },
    { 3.45f,   2 },
    { 3.20f,   0 },
};
} // namespace

BatteryManager& BatteryManager::instance() {
    static BatteryManager inst;
    return inst;
}

BatteryManager::BatteryManager() {}

float BatteryManager::sampleVoltageRaw() {
    uint32_t totalMv = 0;
    for (int i = 0; i < 8; ++i) {
        totalMv += analogReadMilliVolts(BATTERY_ADC_PIN);
        delayMicroseconds(50);
    }
    float avgMv = static_cast<float>(totalMv) / 8.0f;
    return (avgMv / 1000.0f) * BATTERY_DIVIDER_RATIO * BATTERY_CALIBRATION_FACTOR;
}

bool BatteryManager::probePinConnected() {
    // Discharging the ADC pin through internal ~45k pulldown distinguishes a real
    // resistor divider (which rebounds quickly) from a floating high-Z GPIO pin.
    pinMode(BATTERY_ADC_PIN, INPUT_PULLDOWN);
    delay(5);
    pinMode(BATTERY_ADC_PIN, INPUT);
    delay(25);
    float postPulldownV = sampleVoltageRaw();
    return postPulldownV >= 1.5f;
}

int BatteryManager::voltageToPercentage(float voltage) {
    if (voltage <= BATTERY_MIN_V) return 0;
    if (voltage >= BATTERY_MAX_V) return 100;

    // Interpolate along piecewise LiPo LUT
    constexpr size_t n = sizeof(LIPO_SOC_TABLE) / sizeof(LIPO_SOC_TABLE[0]);
    for (size_t i = 0; i + 1 < n; ++i) {
        float vHi = (i == 0 && BATTERY_MAX_V > LIPO_SOC_TABLE[0].voltage) ? BATTERY_MAX_V : LIPO_SOC_TABLE[i].voltage;
        float vLo = (i + 1 == n - 1) ? BATTERY_MIN_V : LIPO_SOC_TABLE[i + 1].voltage;
        if (voltage >= vLo) {
            if (vHi <= vLo) return LIPO_SOC_TABLE[i].percent;
            float frac = (voltage - vLo) / (vHi - vLo);
            float pct = static_cast<float>(LIPO_SOC_TABLE[i + 1].percent) +
                        frac * static_cast<float>(LIPO_SOC_TABLE[i].percent - LIPO_SOC_TABLE[i + 1].percent);
            int rounded = static_cast<int>(pct + 0.5f);
            if (rounded < 0) return 0;
            if (rounded > 100) return 100;
            return rounded;
        }
    }
    return 0;
}

void BatteryManager::begin() {
#if BATTERY_MONITOR_ENABLED
    pinMode(BATTERY_ADC_PIN, INPUT);
    analogReadResolution(12);
    analogSetAttenuation(ADC_11db);

    float initialV = sampleVoltageRaw();
    if (initialV >= 1.5f && probePinConnected()) {
        _batteryConnected = true;
        _smoothedVoltage = sampleVoltageRaw();
        _hasSmoothedSample = true;
        _cachedVoltage = _smoothedVoltage;
        _cachedPercent = voltageToPercentage(_cachedVoltage);
    } else {
        _batteryConnected = false;
        _smoothedVoltage = 0.0f;
        _hasSmoothedSample = false;
        _cachedVoltage = 0.0f;
        _cachedPercent = 0;
    }
    _lastReadMs = millis();

    Serial.printf("[Battery] Monitoring enabled on ADC Pin GPIO %d (Divider: %.1fx)\n",
                  BATTERY_ADC_PIN, BATTERY_DIVIDER_RATIO);
    if (_batteryConnected) {
        Serial.printf("[Battery] Detected battery: %.2f V (~%d%%)\n", _cachedVoltage, _cachedPercent);
    } else {
        Serial.println("[Battery] No battery detected (running on USB power).");
    }
#endif
}

float BatteryManager::getVoltage() {
#if !BATTERY_MONITOR_ENABLED
    return 0.0f;
#else
    uint32_t now = millis();
    // Cache readings for 2 seconds to avoid excessive ADC sampling
    if (now - _lastReadMs < 2000 && _lastReadMs != 0) {
        return _cachedVoltage;
    }

    float rawVoltage = sampleVoltageRaw();
    _lastReadMs = now;

    if (rawVoltage < 1.5f) {
        _batteryConnected = false;
        _hasSmoothedSample = false;
        _smoothedVoltage = 0.0f;
        _cachedVoltage = rawVoltage;
        _cachedPercent = 0;
        return _cachedVoltage;
    }

    // Re-verify with pulldown probe only on disconnected -> connected transitions
    // so floating-pin noise cannot falsely assert a battery later.
    if (!_batteryConnected) {
        if (!probePinConnected()) {
            _cachedVoltage = 0.0f;
            _cachedPercent = 0;
            return 0.0f;
        }
        rawVoltage = sampleVoltageRaw();
        _batteryConnected = true;
    }

    if (!_hasSmoothedSample) {
        _smoothedVoltage = rawVoltage;
        _hasSmoothedSample = true;
    } else {
        _smoothedVoltage = 0.25f * rawVoltage + 0.75f * _smoothedVoltage;
    }

    _cachedVoltage = _smoothedVoltage;
    _cachedPercent = voltageToPercentage(_cachedVoltage);
    return _cachedVoltage;
#endif
}

int BatteryManager::getPercentage() {
    getVoltage();
    return _cachedPercent;
}

bool BatteryManager::isBatteryConnected() {
    getVoltage();
    return _batteryConnected;
}

void BatteryManager::applyTxPower() {
    int8_t power = _lowPowerEnabled.load(std::memory_order_relaxed) ? 44 : 78; // 11 dBm vs 19.5 dBm
    esp_err_t err = esp_wifi_set_max_tx_power(power);
    if (err != ESP_OK && err != ESP_ERR_WIFI_NOT_INIT) {
        Serial.printf("[Power] Failed to set Wi-Fi TX power (%d)\n", static_cast<int>(err));
    }
}

void BatteryManager::setLowPowerMode(bool enable) {
    _lowPowerEnabled.store(enable, std::memory_order_relaxed);
    int maxMhz = enable ? 160 : 240;

    esp_pm_config_t pmCfg = {
        .max_freq_mhz = maxMhz,
        .min_freq_mhz = 80,
        .light_sleep_enable = false
    };
    esp_err_t pmErr = esp_pm_configure(&pmCfg);
    if (pmErr == ESP_OK) {
        Serial.printf("[Power] %s: DFS %d-%d MHz\n",
                      enable ? "Low-Power Mode" : "Standard Performance",
                      pmCfg.min_freq_mhz, pmCfg.max_freq_mhz);
    } else {
        Serial.printf("[Power] %s: Setting CPU to %d MHz and %s Wi-Fi TX power (%s)\n",
                      enable ? "Low-Power Mode" : "Standard Performance",
                      maxMhz,
                      enable ? "reducing" : "standard",
                      enable ? "11 dBm" : "19.5 dBm");
        if (!setCpuFrequencyMhz(maxMhz)) {
            Serial.printf("[Power] Failed to switch CPU frequency to %d MHz\n", maxMhz);
        }
    }

    wifi_mode_t wmode = WIFI_MODE_NULL;
    if (esp_wifi_get_mode(&wmode) == ESP_OK) {
        wifi_ps_type_t ps = (enable && wmode == WIFI_MODE_STA) ? WIFI_PS_MIN_MODEM : WIFI_PS_NONE;
        esp_wifi_set_ps(ps);
    }
    applyTxPower();
}
