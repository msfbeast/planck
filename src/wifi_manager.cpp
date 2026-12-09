#include "wifi_manager.h"
#include "config.h"
#include "storage_manager.h"
#include "battery_manager.h"
#include "stats_manager.h"
#include "time_utils.h"
#include <esp_wifi.h>
#include <esp_task_wdt.h>
#include <WiFiUdp.h>
#include <HTTPClient.h>
#include <time.h>

// Dashboard-set Home Wi-Fi that never connects falls back to the setup hotspot after this long,
// and retries Home mode periodically in case a home router booted slower after a power outage.
static const uint32_t HOME_SETUP_FALLBACK_MS = 60000UL;
static const uint32_t HOME_FALLBACK_RETRY_MS = 10UL * 60UL * 1000UL;
static const uint32_t TRAVEL_RETRY_MIN_MS = 15000UL;
static const uint32_t TRAVEL_RETRY_MAX_MS = 120000UL;
static const uint32_t EPOCH_VALID_MIN = 1700000000UL;
static const char* CAPTIVE_PORTAL_FALLBACK_URL = "http://cp.cloudflare.com/generate_204";

WifiManager& WifiManager::instance() {
    static WifiManager inst;
    return inst;
}

WifiManager::WifiManager() {}

void WifiManager::startMdns() {
    MDNS.end();
    if (MDNS.begin(MDNS_HOSTNAME)) {
        MDNS.addService("http", "tcp", WEB_SERVER_PORT);
        MDNS.addService("domain", "udp", DNS_PORT);
        Serial.printf("[mDNS] Responder started at http://%s.local\n", MDNS_HOSTNAME);
    }
}

void WifiManager::syncTimeSntp() {
    configTime(0, 0, "pool.ntp.org", "time.cloudflare.com", "time.google.com");
}

void WifiManager::applyPowerSave() {
    // Enable WIFI_PS_MIN_MODEM in Home STA mode when low-power mode is active;
    // AP+STA (Travel mode) and standard mode keep WIFI_PS_NONE for beacon & latency stability.
    wifi_ps_type_t ps = (_mode.load(std::memory_order_relaxed) == MODE_HOME &&
                         BatteryManager::instance().isLowPowerMode())
                        ? WIFI_PS_MIN_MODEM
                        : WIFI_PS_NONE;
    WiFi.setSleep(ps);
    esp_wifi_set_ps(ps);
    BatteryManager::instance().applyTxPower();
}

bool WifiManager::begin() {
    static bool ip6EventRegistered = false;
    if (!ip6EventRegistered) {
        ip6EventRegistered = true;
        WiFi.onEvent([](arduino_event_id_t, arduino_event_info_t) {
            if (WifiManager::instance().isTravelMode()) return;
            String ll6 = WifiManager::instance().getLinkLocalIPv6();
            String g6 = WifiManager::instance().getGlobalIPv6();
            if (ll6.length() > 0 || g6.length() > 0) {
                Serial.printf("[WiFi] IPv6 Active: Link-Local=%s%s%s\n",
                              ll6.length() > 0 ? ll6.c_str() : "none",
                              g6.length() > 0 ? ", Global=" : "",
                              g6.length() > 0 ? g6.c_str() : "");
            }
        }, ARDUINO_EVENT_WIFI_STA_GOT_IP6);
    }

    SystemSettings settings;
    if (StorageManager::instance().loadSettings(settings)) {
        _mode.store(static_cast<OperatingMode>(settings.operating_mode), std::memory_order_relaxed);
        _travelApSsid = settings.travel_ap_ssid;
        _travelApPassword = settings.travel_ap_password;
    }

    if (_mode.load(std::memory_order_relaxed) == MODE_TRAVEL) {
        return startTravelMode();
    } else {
        return startHomeMode();
    }
}

bool WifiManager::compiledHomeCredentialsSet() {
    // config.example.h ships with a placeholder SSID (used for the public web-flasher image)
    return strlen(WIFI_SSID) > 0 && strcmp(WIFI_SSID, "Your_WiFi_SSID") != 0;
}

bool WifiManager::resolveHomeConfig(HomeWifiConfig& out) const {
    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);

    out.dns1 = IPAddress(STATIC_DNS1);
    out.dns2 = IPAddress(STATIC_DNS2);
    IPAddress parsedDns;
    if (parsedDns.fromString(settings.upstream_primary) && static_cast<uint32_t>(parsedDns) != 0) {
        out.dns1 = parsedDns;
    }
    if (parsedDns.fromString(settings.upstream_fallback) && static_cast<uint32_t>(parsedDns) != 0) {
        out.dns2 = parsedDns;
    }

    if (settings.home_ssid.length() > 0) {
        out.fromDashboard = true;
        out.ssid = settings.home_ssid;
        out.password = settings.home_password;
        out.useStaticIp = false;

        IPAddress ip, gateway, subnet(255, 255, 255, 0);
        if (settings.home_static_ip.length() > 0 &&
            ip.fromString(settings.home_static_ip) && gateway.fromString(settings.home_gateway)) {
            if (settings.home_subnet.length() > 0) {
                IPAddress parsedSubnet;
                if (parsedSubnet.fromString(settings.home_subnet) && parsedSubnet[0] == 255) subnet = parsedSubnet;
            }
            out.useStaticIp = true;
            out.ip = ip;
            out.gateway = gateway;
            out.subnet = subnet;
        }
        return true;
    }

    if (!compiledHomeCredentialsSet()) return false;

    out.fromDashboard = false;
    out.ssid = WIFI_SSID;
    out.password = WIFI_PASSWORD;
#if STATIC_IP_ENABLED
    out.useStaticIp = true;
    out.ip = IPAddress(STATIC_IP);
    out.gateway = IPAddress(STATIC_GATEWAY);
    out.subnet = IPAddress(STATIC_SUBNET);
#else
    out.useStaticIp = false;
#endif
    return true;
}

bool WifiManager::hasHomeCredentials() const {
    HomeWifiConfig cfg;
    return resolveHomeConfig(cfg);
}

bool WifiManager::startHomeMode() {
    HomeWifiConfig cfg;
    if (!resolveHomeConfig(cfg)) {
        Serial.println("\n[WiFi] No Home Wi-Fi configured. Starting the Travel hotspot for setup instead.");
        return startTravelMode();
    }

    Serial.println("\n[WiFi] Initializing in HOME DNS Mode (STA)...");
    _mode.store(MODE_HOME, std::memory_order_relaxed);
    _staConnected.store(false, std::memory_order_relaxed);
    _naptEnabled.store(false, std::memory_order_relaxed);
    _captivePortalDetected.store(false, std::memory_order_relaxed);
    _travelStaState = TravelStaState::IDLE;
    _connectingSsid = "";
    _connectingPass = "";
    _connectingSaveOnSuccess = false;
    _currentUpstreamSsid = "";
    _homeSsid = cfg.ssid;
    _homeFromDashboard = cfg.fromDashboard;
    _homeEverConnected = false;
    _homeStartMs = millis();
    _lastReconnectAttemptMs = millis();

    WiFi.disconnect(true);
    WiFi.mode(WIFI_STA);
    WiFi.enableIPv6(true);
    WiFi.setAutoReconnect(true);

    applyPowerSave();

    if (cfg.useStaticIp) {
        Serial.printf("[WiFi] Configuring Static IP: %s (Gateway: %s, Subnet: %s, DNS: %s, %s)\n",
                      cfg.ip.toString().c_str(), cfg.gateway.toString().c_str(),
                      cfg.subnet.toString().c_str(), cfg.dns1.toString().c_str(),
                      cfg.dns2.toString().c_str());

        if (!WiFi.config(cfg.ip, cfg.gateway, cfg.subnet, cfg.dns1, cfg.dns2)) {
            Serial.println("[WiFi] Static IP configuration failed! Falling back to DHCP.");
            WiFi.config(IPAddress(), IPAddress(), IPAddress());
        }
    } else {
        Serial.println("[WiFi] Using DHCP for Home mode IP address.");
        WiFi.config(IPAddress(), IPAddress(), IPAddress());
    }

    Serial.printf("[WiFi] Connecting to SSID: %s ...\n", cfg.ssid.c_str());
    WiFi.begin(cfg.ssid.c_str(), cfg.password.c_str());

    uint32_t startMs = millis();
    while (WiFi.status() != WL_CONNECTED && (millis() - startMs < 5000)) {
        if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
        vTaskDelay(pdMS_TO_TICKS(150));
        Serial.print(".");
    }
    Serial.println();

    if (WiFi.status() == WL_CONNECTED) {
        _staConnected.store(true, std::memory_order_relaxed);
        _homeEverConnected = true;
        _inHomeSetupFallback = false;
        _currentUpstreamSsid = cfg.ssid;
        Serial.printf("[WiFi] Connected! IP Address: %s\n", WiFi.localIP().toString().c_str());
        Serial.printf("[WiFi] Signal RSSI: %d dBm\n", WiFi.RSSI());

        // Broadcast ARP/UDP network announcement to prime local router & subnet ARP tables
        WiFiUDP probeUdp;
        probeUdp.begin(0);
        probeUdp.beginPacket(IPAddress(255, 255, 255, 255), 53);
        probeUdp.print("adblock-announcement");
        probeUdp.endPacket();
        probeUdp.stop();

        syncTimeSntp();
        startMdns();
        return true;
    } else {
        Serial.println("[WiFi] Initial connection timed out! Will continue attempting in background.");
        _staConnected.store(false, std::memory_order_relaxed);
        return false;
    }
}

bool WifiManager::startTravelMode() {
    Serial.println("\n[WiFi] Initializing in POCKET TRAVEL HOTSPOT Mode (AP+STA)...");
    _mode.store(MODE_TRAVEL, std::memory_order_relaxed);
    _staConnected.store(false, std::memory_order_relaxed);
    _naptEnabled.store(false, std::memory_order_relaxed);
    _captivePortalDetected.store(false, std::memory_order_relaxed);
    _travelStaState = TravelStaState::IDLE;
    _connectingSsid = "";
    _connectingPass = "";
    _connectingSaveOnSuccess = false;
    _currentUpstreamSsid = "";
    _lastReconnectAttemptMs = millis();

    WiFi.disconnect(true);
    WiFi.enableIPv6(false);
    WiFi.mode(WIFI_AP_STA);
    // Reconnecting is done by loopWorker via async scans, only to networks a scan has just seen.
    // The driver's own retry would sweep every channel for an absent network, pulling the hotspot off its channel.
    WiFi.setAutoReconnect(false);
    _travelRetryMs = TRAVEL_RETRY_MIN_MS;

    applyPowerSave();

    // 1. Configure and start SoftAP
    IPAddress apIp(TRAVEL_AP_IP);            // 192.168.4.1
    IPAddress apMask(TRAVEL_AP_SUBNET);       // 255.255.255.0
    IPAddress apLease(TRAVEL_AP_LEASE_START); // 192.168.4.2
    IPAddress apDns = apIp;                  // AP DHCP hands out 192.168.4.1 as the ONLY DNS server!

    WiFi.AP.begin();
    WiFi.AP.config(apIp, apIp, apMask, apLease, apDns);
    bool apOk = WiFi.AP.create(_travelApSsid.c_str(), _travelApPassword.c_str(),
                               TRAVEL_AP_CHANNEL, 0, TRAVEL_AP_MAX_CLIENTS);
    _apActive.store(apOk, std::memory_order_relaxed);

    if (apOk) {
        Serial.println("-------------------------------------------------------");
        Serial.printf(" ⚛️ Planck Hotspot Active!\n");
        Serial.printf("    SSID:         %s\n", _travelApSsid.c_str());
        Serial.println("    Security:     WPA2-PSK");
        Serial.printf("    Hotspot IP:   %s\n", apIp.toString().c_str());
        Serial.printf("    DNS Assigned: %s (Local Ad-Blocking Engine)\n", apDns.toString().c_str());
        Serial.printf("    Web Setup:    http://%s or http://%s.local\n",
                      apIp.toString().c_str(), MDNS_HOSTNAME);
        Serial.println("-------------------------------------------------------");

        startMdns();
    } else {
        Serial.println("[ERROR] Failed to start Travel SoftAP!");
    }

    // 2. Start non-blocking async scan for saved travel upstream networks
    startTravelAutoScan();
    return true;
}

bool WifiManager::collectScanResults(int16_t scanCount) {
    if (scanCount == WIFI_SCAN_RUNNING) return false;
    if (scanCount < 0) {
        WiFi.scanDelete();
        return false;
    }

    _cachedScanResults.clear();
    _cachedScanResults.reserve(static_cast<size_t>(scanCount));
    for (int i = 0; i < scanCount; ++i) {
        ScannedNetwork net;
        net.ssid = WiFi.SSID(i);
        net.rssi = WiFi.RSSI(i);
        net.is_open = (WiFi.encryptionType(i) == WIFI_AUTH_OPEN);
        net.channel = WiFi.channel(i);
        if (net.ssid.length() > 0) {
            _cachedScanResults.push_back(net);
        }
    }
    _lastScanCompletedMs = millis();
    WiFi.scanDelete();
    return true;
}

void WifiManager::startTravelAutoScan() {
    std::vector<UpstreamNetwork> savedList;
    StorageManager::instance().loadTravelNetworks(savedList);
    if (savedList.empty()) {
        _travelStaState = TravelStaState::IDLE;
        return;
    }

    int16_t cur = WiFi.scanComplete();
    if (cur == WIFI_SCAN_RUNNING) {
        _travelStaState = TravelStaState::SCANNING;
        _travelScanStartedMs = millis();
        return;
    }
    if (cur >= 0) {
        collectScanResults(cur);
    }

    Serial.printf("[WiFi] Starting async scan for %u known upstream networks...\n",
                  (unsigned int)savedList.size());
    int16_t started = WiFi.scanNetworks(true, false, false, 150);
    if (started == WIFI_SCAN_RUNNING || started >= 0) {
        _travelStaState = TravelStaState::SCANNING;
        _travelScanStartedMs = millis();
    } else {
        _travelStaState = TravelStaState::IDLE;
    }
}

void WifiManager::beginTravelStaConnect(const String& ssid, const String& password, bool saveOnSuccess) {
    if (_naptEnabled.load(std::memory_order_relaxed)) {
        WiFi.AP.enableNAPT(false);
        _naptEnabled.store(false, std::memory_order_relaxed);
    }
    _captivePortalDetected.store(false, std::memory_order_relaxed);
    _staConnected.store(false, std::memory_order_relaxed);
    _currentUpstreamSsid = "";
    _connectingSsid = ssid;
    _connectingPass = password;
    _connectingSaveOnSuccess = saveOnSuccess;
    _travelConnStartedMs = millis();
    _travelConnTimeoutMs = 6000;
    _travelStaState = TravelStaState::CONNECTING;

    WiFi.disconnect();
    WiFi.begin(ssid.c_str(), password.c_str());
}

void WifiManager::handleTravelStaConnected(const String& ssid, const String& password, bool saveToList) {
    _travelStaState = TravelStaState::IDLE;
    _travelRetryMs = TRAVEL_RETRY_MIN_MS;
    _staConnected.store(true, std::memory_order_relaxed);
    _currentUpstreamSsid = ssid.length() > 0 ? ssid : WiFi.SSID();

    Serial.printf("[WiFi] Connected to Upstream: %s (IP: %s, RSSI: %d dBm)\n",
                  _currentUpstreamSsid.c_str(), WiFi.localIP().toString().c_str(), WiFi.RSSI());

    // Start SNTP before recording travel timestamps so wall-clock epoch can lock
    syncTimeSntp();

    if (_currentUpstreamSsid.length() > 0) {
        time_t rawNow = time(nullptr);
        if (saveToList) {
            StorageManager::instance().addOrUpdateTravelNetwork(_currentUpstreamSsid, password);
        } else if (rawNow > static_cast<time_t>(EPOCH_VALID_MIN)) {
            StorageManager::instance().updateTravelNetworkTimestamp(_currentUpstreamSsid, static_cast<uint32_t>(rawNow));
        }
        if (rawNow <= static_cast<time_t>(EPOCH_VALID_MIN)) {
            _pendingTravelTimestampSsid = _currentUpstreamSsid;
        }
    }

    applyPowerSave();
    WiFi.AP.enableNAPT(true);
    _naptEnabled.store(true, std::memory_order_relaxed);
    Serial.println("[NAPT] Hardware NAPT routing enabled between Planck and Upstream!");

    // Restart mDNS after Travel STA connect (AP channel / netif state may have changed)
    startMdns();
    triggerCaptivePortalCheck();
}

bool WifiManager::connectBestKnownTravelNetwork() {
    std::vector<UpstreamNetwork> savedList;
    StorageManager::instance().loadTravelNetworks(savedList);

    if (savedList.empty()) {
        Serial.println("[WiFi] No saved travel upstream networks. AP ready for client setup.");
        return false;
    }

    auto scanned = scanAvailableNetworks();
    String bestSsid = "";
    String bestPass = "";
    int bestRssi = -100;

    for (const auto& net : scanned) {
        for (const auto& saved : savedList) {
            if (net.ssid.equals(saved.ssid) && net.rssi > bestRssi) {
                bestRssi = net.rssi;
                bestSsid = saved.ssid;
                bestPass = saved.password;
            }
        }
    }

    if (bestSsid.length() == 0) {
        Serial.println("[WiFi] No saved network in range; hotspot stays up for setup.");
        return false;
    }

    Serial.printf("[WiFi] Selected best known network: %s (Signal: %d dBm)\n",
                  bestSsid.c_str(), bestRssi);

    beginTravelStaConnect(bestSsid, bestPass, false);
    uint32_t startMs = millis();
    while (WiFi.status() != WL_CONNECTED && (millis() - startMs < 5000)) {
        if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
        vTaskDelay(pdMS_TO_TICKS(150));
        Serial.print(".");
    }
    Serial.println();

    if (WiFi.status() == WL_CONNECTED) {
        handleTravelStaConnected(bestSsid, bestPass, false);
        _connectingPass = "";
        return true;
    }

    Serial.println("[WiFi] Upstream connection timed out. Will retry in background.");
    WiFi.disconnect();
    _travelStaState = TravelStaState::IDLE;
    _staConnected.store(false, std::memory_order_relaxed);
    _connectingPass = "";
    return false;
}

bool WifiManager::requestOperatingMode(OperatingMode mode) {
    if (mode == MODE_HOME && !hasHomeCredentials()) return false;
    _pendingMode = mode;
    _pendingModeAtMs = millis() + 1000;
    _hasPendingMode = true;
    return true;
}

bool WifiManager::setOperatingMode(OperatingMode mode) {
    _hasPendingApRestart = false;
    if (_mode.load(std::memory_order_relaxed) == mode && !_inHomeSetupFallback) return true;
    if (mode == MODE_HOME && !hasHomeCredentials()) {
        Serial.println("[WiFi] Cannot switch to Home mode: no Home Wi-Fi configured. Set it in the dashboard Settings tab.");
        return false;
    }
    _inHomeSetupFallback = false;
    _mode.store(mode, std::memory_order_relaxed);

    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);
    settings.operating_mode = static_cast<uint8_t>(mode);
    StorageManager::instance().saveSettings(settings);

    Serial.printf("\n[WiFi] Switching Operating Mode to: %s\n",
                  mode == MODE_TRAVEL ? "POCKET TRAVEL HOTSPOT" : "HOME DNS");

    MDNS.end();

    if (mode == MODE_TRAVEL) {
        startTravelMode();
    } else {
        // Leaving the hotspot restarts instead of ending the AP live: packets from hotspot clients
        // still queued on open sockets (the phone that just finished setup, say) reference the AP
        // interface, and freeing them after WiFi.AP.end() jumps through a dead pointer (panic in
        // esp_pbuf_free from WebServer's accept). The mode is saved above, so it boots into Home.
        restartIntoHomeMode();
    }
    return true;
}

void WifiManager::restartIntoHomeMode() {
    StatsManager::instance().saveIfDirty(true);
    Serial.println("[WiFi] Restarting to leave the hotspot cleanly...");
    Serial.flush();
    delay(300);
    ESP.restart();
    for (;;) {
        delay(1000);
    }
}

void WifiManager::setTravelApSSID(const String& ssid) {
    if (_travelApSsid == ssid) return;
    _travelApSsid = ssid;
    if (_mode.load(std::memory_order_relaxed) == MODE_TRAVEL && _apActive.load(std::memory_order_relaxed)) {
        _hasPendingApRestart = true;
        _pendingApRestartAtMs = millis() + 1000;
    }
}

void WifiManager::setTravelApPassword(const String& pass) {
    if (_travelApPassword == pass) return;
    _travelApPassword = pass;
    if (_mode.load(std::memory_order_relaxed) == MODE_TRAVEL && _apActive.load(std::memory_order_relaxed)) {
        _hasPendingApRestart = true;
        _pendingApRestartAtMs = millis() + 1000;
    }
}

void WifiManager::performCaptivePortalCheck() {
    if (WiFi.status() != WL_CONNECTED) {
        _captivePortalDetected.store(false, std::memory_order_relaxed);
        return;
    }

    auto probeUrl = [](const char* url) -> int {
        HTTPClient http;
        http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
        http.setConnectTimeout(3000);
        http.setTimeout(3000);
        if (!http.begin(url)) return -1;
        int code = http.GET();
        http.end();
        return code;
    };

    int httpCode = probeUrl(CAPTIVE_PORTAL_CHECK_URL);
    if (httpCode <= 0) {
        int altCode = probeUrl(CAPTIVE_PORTAL_FALLBACK_URL);
        if (altCode > 0) httpCode = altCode;
    }

    if (httpCode == 204) {
        _captivePortalDetected.store(false, std::memory_order_relaxed);
        Serial.println("[Portal Check] Internet access verified (HTTP 204 No Content).");
    } else if (httpCode > 0) {
        _captivePortalDetected.store(true, std::memory_order_relaxed);
        Serial.printf("[Portal Check] ⚠️ Hotel Captive Portal Detected! (HTTP Status: %d)\n", httpCode);
    } else {
        _captivePortalDetected.store(false, std::memory_order_relaxed);
        Serial.printf("[Portal Check] Connectivity probe timed out / failed (%d)\n", httpCode);
    }
    _lastCaptivePortalCheckMs = millis();
}

void WifiManager::portalCheckTaskEntry(void* param) {
    WifiManager* self = static_cast<WifiManager*>(param);
    self->performCaptivePortalCheck();
    self->_portalCheckRunning.store(false, std::memory_order_release);
    vTaskDelete(NULL);
}

void WifiManager::triggerCaptivePortalCheck() {
    if (WiFi.status() != WL_CONNECTED) {
        _captivePortalDetected.store(false, std::memory_order_relaxed);
        return;
    }
    bool expected = false;
    if (!_portalCheckRunning.compare_exchange_strong(expected, true)) {
        return;
    }
    _lastCaptivePortalCheckMs = millis();

    // Offload HTTP probe to Core 0 so Core 1 loopTask & WebDashboard stay responsive
    if (xTaskCreatePinnedToCore(portalCheckTaskEntry, "PortalCheck", 5120, this, 1, nullptr, 0) != pdPASS) {
        _portalCheckRunning.store(false, std::memory_order_release);
    }
}

std::vector<ScannedNetwork> WifiManager::scanAvailableNetworks() {
    uint32_t now = millis();
    if (_lastScanCompletedMs != 0 && (now - _lastScanCompletedMs < 3000) && !_cachedScanResults.empty()) {
        return _cachedScanResults;
    }

    int16_t status = WiFi.scanComplete();
    if (status != WIFI_SCAN_RUNNING) {
        if (status >= 0) {
            collectScanResults(status);
        }
        status = WiFi.scanNetworks(true, false, false, 150);
    }

    uint32_t waitStart = millis();
    while (status == WIFI_SCAN_RUNNING && (millis() - waitStart < 5000)) {
        if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
        vTaskDelay(pdMS_TO_TICKS(20));
        status = WiFi.scanComplete();
    }

    if (status >= 0) {
        collectScanResults(status);
        if (_travelStaState == TravelStaState::SCANNING) {
            _travelStaState = TravelStaState::IDLE;
        }
    } else if (status == WIFI_SCAN_RUNNING) {
        WiFi.scanDelete();
        if (_travelStaState == TravelStaState::SCANNING) {
            _travelStaState = TravelStaState::IDLE;
        }
    }
    return _cachedScanResults;
}

bool WifiManager::requestUpstreamConnect(const String& ssid, const String& password) {
    if (_mode.load(std::memory_order_relaxed) != MODE_TRAVEL || ssid.length() == 0) return false;
    _pendingJoinSsid = ssid;
    _pendingJoinPassword = password;
    _pendingJoinAtMs = millis() + 1000;
    _hasPendingJoin = true;
    return true;
}

bool WifiManager::connectToUpstream(const String& ssid, const String& password) {
    if (_mode.load(std::memory_order_relaxed) != MODE_TRAVEL) return false;

    Serial.printf("[WiFi] Manually connecting to upstream Wi-Fi: %s ...\n", ssid.c_str());
    if (_travelStaState == TravelStaState::SCANNING) {
        WiFi.scanDelete();
        _travelStaState = TravelStaState::IDLE;
    }
    beginTravelStaConnect(ssid, password, true);

    uint32_t startMs = millis();
    while (WiFi.status() != WL_CONNECTED && (millis() - startMs < 6000)) {
        if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
        vTaskDelay(pdMS_TO_TICKS(150));
    }

    if (WiFi.status() == WL_CONNECTED) {
        handleTravelStaConnected(ssid, password, true);
        _connectingPass = "";
        return true;
    } else {
        Serial.println("[WiFi] Failed to connect to specified upstream network.");
        WiFi.disconnect();
        _travelStaState = TravelStaState::IDLE;
        _staConnected.store(false, std::memory_order_relaxed);
        _currentUpstreamSsid = "";
        _connectingPass = "";
        return false;
    }
}

void WifiManager::disconnectUpstream() {
    WiFi.disconnect();
    _travelStaState = TravelStaState::IDLE;
    _connectingSaveOnSuccess = false;
    _connectingPass = "";
    _staConnected.store(false, std::memory_order_relaxed);
    _captivePortalDetected.store(false, std::memory_order_relaxed);
    _currentUpstreamSsid = "";
    if (_naptEnabled.load(std::memory_order_relaxed)) {
        WiFi.AP.enableNAPT(false);
        _naptEnabled.store(false, std::memory_order_relaxed);
    }
}

void WifiManager::resetToDefaults() {
    Serial.println("\n[System] Performing Factory Reset of Wi-Fi Settings...");
    StorageManager::instance().clearTravelNetworks();
    StatsManager::instance().resetStats();

    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);
    settings.home_ssid = "";
    settings.home_password = "";
    settings.home_static_ip = "";
    settings.home_gateway = "";
    settings.home_subnet = "";
    // Without compiled-in Home Wi-Fi, come back up as the setup hotspot
    settings.operating_mode = compiledHomeCredentialsSet() ? MODE_HOME : MODE_TRAVEL;
    settings.travel_ap_ssid = TRAVEL_AP_SSID;
    settings.travel_ap_password = TRAVEL_AP_PASSWORD;
    // Also the way back from a forgotten admin password: with the public image this is the
    // default again, so the dashboard runs first-run setup on the next visit
    settings.admin_password = ADMIN_PASSWORD;
    StorageManager::instance().saveSettings(settings);

    delay(200);
    ESP.restart();
}

void WifiManager::loopWorker() {
    uint32_t now = millis();

    if (_hasPendingMode && millisReached(now, _pendingModeAtMs)) {
        _hasPendingMode = false;
        setOperatingMode(_pendingMode);
        return;
    }

    if (_hasPendingApRestart && millisReached(now, _pendingApRestartAtMs)) {
        _hasPendingApRestart = false;
        if (_mode.load(std::memory_order_relaxed) == MODE_TRAVEL) {
            Serial.println("[WiFi] Restarting Travel SoftAP to apply updated SSID/password...");
            startTravelMode();
        }
        return;
    }

    if (_hasPendingJoin && millisReached(now, _pendingJoinAtMs)) {
        _hasPendingJoin = false;
        if (_mode.load(std::memory_order_relaxed) == MODE_TRAVEL) {
            Serial.printf("[WiFi] Non-blocking join to upstream Wi-Fi: %s ...\n", _pendingJoinSsid.c_str());
            if (_travelStaState == TravelStaState::SCANNING) {
                WiFi.scanDelete();
            }
            beginTravelStaConnect(_pendingJoinSsid, _pendingJoinPassword, true);
        }
        _pendingJoinPassword = "";
        return;
    }

    if (_mode.load(std::memory_order_relaxed) == MODE_HOME) {
        if (WiFi.status() != WL_CONNECTED) {
            if (_staConnected.load(std::memory_order_relaxed)) {
                Serial.println("[WiFi] Connection lost! Initiating auto-reconnect...");
                _staConnected.store(false, std::memory_order_relaxed);
            }

            // A dashboard-entered Home Wi-Fi that has never worked falls back to the setup
            // hotspot after 60s without saving MODE_TRAVEL, and retries Home every 10 min.
            if (_homeFromDashboard && !_homeEverConnected && now - _homeStartMs >= HOME_SETUP_FALLBACK_MS) {
                _inHomeSetupFallback = true;
                _lastHomeRetryMs = now;
                Serial.println("[WiFi] Home Wi-Fi never connected. Starting setup hotspot (http://192.168.4.1); retrying Home every 10 min.");
                MDNS.end();
                startTravelMode();
                return;
            }

            if (now - _lastReconnectAttemptMs >= 5000) {
                _lastReconnectAttemptMs = now;
                Serial.printf("[WiFi] Reconnecting to %s ...\n", _homeSsid.c_str());
                WiFi.disconnect();
                WiFi.reconnect();
            }
        } else {
            if (!_staConnected.load(std::memory_order_relaxed)) {
                _staConnected.store(true, std::memory_order_relaxed);
                _homeEverConnected = true;
                _inHomeSetupFallback = false;
                _currentUpstreamSsid = _homeSsid;
                Serial.printf("[WiFi] Reconnected! IP Address: %s (RSSI: %d dBm)\n",
                              WiFi.localIP().toString().c_str(), WiFi.RSSI());
                applyPowerSave();
                syncTimeSntp();
                startMdns();
            }
        }
    } else {
        // MODE_TRAVEL
        if (_inHomeSetupFallback && hasHomeCredentials() && (now - _lastHomeRetryMs >= HOME_FALLBACK_RETRY_MS)) {
            _lastHomeRetryMs = now;
            Serial.println("[WiFi] Retrying Home Wi-Fi from setup fallback...");
            if (_travelStaState == TravelStaState::SCANNING) {
                WiFi.scanDelete();
                _travelStaState = TravelStaState::IDLE;
            }
            // Don't pull the hotspot from under someone who is using it to fix the Wi-Fi settings
            if (getConnectedStationsCount() > 0) {
                Serial.println("[WiFi] Hotspot in use; retrying Home Wi-Fi later.");
                return;
            }
            // Same reason as setOperatingMode: restart rather than end the AP live. Settings still
            // say Home, so this boots straight into it (and falls back again after 60 s if it fails).
            restartIntoHomeMode();
            return;
        }

        if (WiFi.status() == WL_CONNECTED) {
            if (!_staConnected.load(std::memory_order_relaxed)) {
                String ssid = _connectingSsid.length() > 0 ? _connectingSsid : WiFi.SSID();
                handleTravelStaConnected(ssid, _connectingPass, _connectingSaveOnSuccess);
                _connectingSaveOnSuccess = false;
                _connectingPass = "";
                _connectingSsid = "";
            }

            // Backfill travel network last_connected once SNTP locks
            if (_pendingTravelTimestampSsid.length() > 0) {
                time_t rawNow = time(nullptr);
                if (rawNow > static_cast<time_t>(EPOCH_VALID_MIN)) {
                    StorageManager::instance().updateTravelNetworkTimestamp(
                        _pendingTravelTimestampSsid, static_cast<uint32_t>(rawNow));
                    _pendingTravelTimestampSsid = "";
                }
            }

            // Periodic captive portal check every 45 seconds (non-blocking Core 0 task)
            if (now - _lastCaptivePortalCheckMs >= 45000UL) {
                triggerCaptivePortalCheck();
            }
        } else {
            if (_staConnected.load(std::memory_order_relaxed)) {
                Serial.println("[WiFi] Upstream connection lost.");
                _staConnected.store(false, std::memory_order_relaxed);
                _captivePortalDetected.store(false, std::memory_order_relaxed);
                _currentUpstreamSsid = "";
                _travelRetryMs = TRAVEL_RETRY_MIN_MS;
                if (_naptEnabled.load(std::memory_order_relaxed)) {
                    WiFi.AP.enableNAPT(false);
                    _naptEnabled.store(false, std::memory_order_relaxed);
                }
            }

            if (_travelStaState == TravelStaState::SCANNING) {
                int16_t scanRes = WiFi.scanComplete();
                if (scanRes == WIFI_SCAN_RUNNING) {
                    if (now - _travelScanStartedMs > 6000) {
                        WiFi.scanDelete();
                        _travelStaState = TravelStaState::IDLE;
                        _lastReconnectAttemptMs = now;
                    }
                } else {
                    bool ok = collectScanResults(scanRes);
                    _travelStaState = TravelStaState::IDLE;
                    String bestSsid = "";
                    String bestPass = "";
                    int bestRssi = -100;
                    if (ok) {
                        std::vector<UpstreamNetwork> savedList;
                        StorageManager::instance().loadTravelNetworks(savedList);
                        for (const auto& net : _cachedScanResults) {
                            for (const auto& saved : savedList) {
                                if (net.ssid.equals(saved.ssid) && net.rssi > bestRssi) {
                                    bestRssi = net.rssi;
                                    bestSsid = saved.ssid;
                                    bestPass = saved.password;
                                }
                            }
                        }
                    }
                    if (bestSsid.length() > 0) {
                        Serial.printf("[WiFi] Selected best known network: %s (Signal: %d dBm)\n",
                                      bestSsid.c_str(), bestRssi);
                        beginTravelStaConnect(bestSsid, bestPass, false);
                    } else {
                        Serial.println("[WiFi] No saved network in range; hotspot stays up for setup.");
                        if (_travelRetryMs < TRAVEL_RETRY_MAX_MS) {
                            _travelRetryMs = (_travelRetryMs * 2 > TRAVEL_RETRY_MAX_MS)
                                                 ? TRAVEL_RETRY_MAX_MS : (_travelRetryMs * 2);
                        }
                        _lastReconnectAttemptMs = millis();
                    }
                }
            } else if (_travelStaState == TravelStaState::CONNECTING) {
                if (now - _travelConnStartedMs >= _travelConnTimeoutMs) {
                    Serial.println("[WiFi] Upstream connection timed out. Will retry in background.");
                    WiFi.disconnect();
                    _travelStaState = TravelStaState::IDLE;
                    _connectingSaveOnSuccess = false;
                    _connectingPass = "";
                    _connectingSsid = "";
                    if (_travelRetryMs < TRAVEL_RETRY_MAX_MS) {
                        _travelRetryMs = (_travelRetryMs * 2 > TRAVEL_RETRY_MAX_MS)
                                             ? TRAVEL_RETRY_MAX_MS : (_travelRetryMs * 2);
                    }
                    _lastReconnectAttemptMs = millis();
                }
            } else { // IDLE
                if (now - _lastReconnectAttemptMs >= _travelRetryMs) {
                    _lastReconnectAttemptMs = now;
                    startTravelAutoScan();
                }
            }
        }
    }
}

bool WifiManager::isConnected() const {
    return WiFi.status() == WL_CONNECTED;
}

bool WifiManager::isApActive() const {
    return _apActive.load(std::memory_order_relaxed);
}

IPAddress WifiManager::getLocalIP() const {
    if (_mode.load(std::memory_order_relaxed) == MODE_TRAVEL) {
        return IPAddress(TRAVEL_AP_IP);
    }
    return WiFi.localIP();
}

IPAddress WifiManager::getStaIP() const {
    return WiFi.localIP();
}

IPAddress WifiManager::getApIP() const {
    return IPAddress(TRAVEL_AP_IP);
}

static bool extractValidIpv6Bytes(const IPAddress& addr, uint8_t out[16]) {
    if (addr.type() != IPv6) return false;
    bool anyNonZero = false;
    for (int i = 0; i < 16; ++i) {
        out[i] = addr[i];
        if (out[i] != 0) anyNonZero = true;
    }
    return anyNonZero;
}

static String formatValidIpv6(const IPAddress& addr) {
    uint8_t raw[16];
    if (!extractValidIpv6Bytes(addr, raw)) return "";
    return addr.toString(false);
}

String WifiManager::getLinkLocalIPv6() const {
    if (isTravelMode() || WiFi.status() != WL_CONNECTED) return "";
    return formatValidIpv6(WiFi.linkLocalIPv6());
}

String WifiManager::getGlobalIPv6() const {
    if (isTravelMode() || WiFi.status() != WL_CONNECTED) return "";
    return formatValidIpv6(WiFi.globalIPv6());
}

bool WifiManager::getGlobalIPv6Bytes(uint8_t out[16]) const {
    if (!out || isTravelMode() || WiFi.status() != WL_CONNECTED) return false;
    return extractValidIpv6Bytes(WiFi.globalIPv6(), out);
}

int WifiManager::getRSSI() const {
    return WiFi.RSSI();
}

String WifiManager::getMacAddress() const {
    return WiFi.macAddress();
}

String WifiManager::getUpstreamSSID() const {
    if (WiFi.status() == WL_CONNECTED) {
        return _currentUpstreamSsid.length() > 0 ? _currentUpstreamSsid : WiFi.SSID();
    }
    return "Disconnected";
}

int WifiManager::getConnectedStationsCount() const {
    if (_mode.load(std::memory_order_relaxed) == MODE_TRAVEL && _apActive.load(std::memory_order_relaxed)) {
        return WiFi.softAPgetStationNum();
    }
    return 0;
}
