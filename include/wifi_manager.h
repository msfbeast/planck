#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include <ESPmDNS.h>
#include <atomic>
#include <vector>
#include "config.h"

// Home Wi-Fi connection details, from dashboard settings or config.h
struct HomeWifiConfig {
    String ssid;
    String password;
    bool useStaticIp = false;
    bool fromDashboard = false;   // true when set in the dashboard, false when from config.h
    IPAddress ip;
    IPAddress gateway;
    IPAddress subnet;
    IPAddress dns1;
    IPAddress dns2;
};

struct ScannedNetwork {
    String ssid;
    int rssi;
    bool is_open;
    uint8_t channel;
};

class WifiManager {
public:
    static WifiManager& instance();

    bool begin();
    void loopWorker(); // Handles auto-reconnect, NAPT, and captive portal checks on Core 1 (loopTask)

    // Operating mode management
    OperatingMode getOperatingMode() const { return _mode.load(std::memory_order_relaxed); }
    // Returns false (and stays put) when switching to Home without Home Wi-Fi configured
    bool setOperatingMode(OperatingMode mode);
    // Schedules a mode switch from loopWorker() ~1s later, so a web request can reply first
    bool requestOperatingMode(OperatingMode mode);
    bool isTravelMode() const { return _mode.load(std::memory_order_relaxed) == MODE_TRAVEL; }

    // Connectivity status
    bool isConnected() const;          // STA connected to upstream
    bool isApActive() const;           // AP is broadcasting
    IPAddress getLocalIP() const;      // STA IP in Home mode, or AP IP in Travel mode
    IPAddress getStaIP() const;        // Upstream STA IP
    IPAddress getApIP() const;         // Travel Hotspot AP IP (192.168.4.1)
    String getLinkLocalIPv6() const;   // Home STA link-local IPv6 (empty if unavailable)
    String getGlobalIPv6() const;      // Home STA global/ULA IPv6 (empty if unavailable)
    bool getGlobalIPv6Bytes(uint8_t out[16]) const; // Raw 16-byte global/ULA IPv6 when in Home mode
    int getRSSI() const;               // Upstream RSSI
    String getMacAddress() const;
    String getUpstreamSSID() const;
    int getConnectedStationsCount() const;

    // Upstream network management (Travel Mode)
    bool connectToUpstream(const String& ssid, const String& password);
    // Schedules connectToUpstream() from loopWorker() ~1s later, so a web request can reply first
    bool requestUpstreamConnect(const String& ssid, const String& password);
    void disconnectUpstream();
    std::vector<ScannedNetwork> scanAvailableNetworks();

    // Captive Portal Detection
    bool isCaptivePortalDetected() const { return _captivePortalDetected.load(std::memory_order_relaxed); }
    void triggerCaptivePortalCheck();

    // Hotspot settings
    String getTravelApSSID() const { return _travelApSsid; }
    void setTravelApSSID(const String& ssid);
    void setTravelApPassword(const String& pass);

    // Home Wi-Fi: dashboard settings override the compiled-in config.h values
    bool hasHomeCredentials() const;
    static bool compiledHomeCredentialsSet();

    // Factory reset Wi-Fi settings
    void resetToDefaults();

private:
    enum class TravelStaState : uint8_t {
        IDLE = 0,
        SCANNING,
        CONNECTING
    };

    WifiManager();

    std::atomic<OperatingMode> _mode{DEFAULT_OPERATING_MODE};
    std::atomic<bool> _staConnected{false};
    std::atomic<bool> _apActive{false};
    std::atomic<bool> _naptEnabled{false};
    std::atomic<bool> _captivePortalDetected{false};
    std::atomic<bool> _portalCheckRunning{false};

    String _travelApSsid = TRAVEL_AP_SSID;
    String _travelApPassword = TRAVEL_AP_PASSWORD;
    String _currentUpstreamSsid = "";
    String _homeSsid = "";
    bool _homeFromDashboard = false;
    bool _homeEverConnected = false;
    uint32_t _homeStartMs = 0;
    bool _inHomeSetupFallback = false;
    uint32_t _lastHomeRetryMs = 0;

    bool _hasPendingJoin = false;
    String _pendingJoinSsid;
    String _pendingJoinPassword;
    uint32_t _pendingJoinAtMs = 0;

    bool _hasPendingMode = false;
    OperatingMode _pendingMode = MODE_HOME;
    uint32_t _pendingModeAtMs = 0;

    bool _hasPendingApRestart = false;
    uint32_t _pendingApRestartAtMs = 0;

    TravelStaState _travelStaState = TravelStaState::IDLE;
    uint32_t _travelScanStartedMs = 0;
    uint32_t _travelConnStartedMs = 0;
    uint32_t _travelConnTimeoutMs = 6000;
    String _connectingSsid;
    String _connectingPass;
    bool _connectingSaveOnSuccess = false;
    String _pendingTravelTimestampSsid;

    std::vector<ScannedNetwork> _cachedScanResults;
    uint32_t _lastScanCompletedMs = 0;

    uint32_t _lastReconnectAttemptMs = 0;
    uint32_t _travelRetryMs = 15000;  // grows while no saved network is in range, so scans don't keep the hotspot off its channel
    uint32_t _lastCaptivePortalCheckMs = 0;

    bool resolveHomeConfig(HomeWifiConfig& out) const;
    bool startHomeMode();
    [[noreturn]] void restartIntoHomeMode();
    bool startTravelMode();
    bool connectBestKnownTravelNetwork();
    void startTravelAutoScan();
    void beginTravelStaConnect(const String& ssid, const String& password, bool saveOnSuccess);
    bool collectScanResults(int16_t scanCount);
    void performCaptivePortalCheck();
    static void portalCheckTaskEntry(void* param);
    void applyPowerSave();
    void startMdns();
    void syncTimeSntp();
    void handleTravelStaConnected(const String& ssid, const String& password, bool saveToList);
};
