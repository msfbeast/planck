#pragma once
#include <Arduino.h>
#include <FS.h>
#include <LittleFS.h>
#include <SD.h>
#include <SPI.h>

#include "config.h"
#include <vector>

struct SystemSettings {
    uint8_t operating_mode = DEFAULT_OPERATING_MODE;
    bool block_subdomains = true;
    bool led_blink = true;
    bool low_power_mode = false;
    bool encrypted_dns = true;     // DNS-over-TLS to known resolvers, plain DNS when unavailable
    String admin_password = "admin123";
    String upstream_primary = "1.1.1.1";
    String upstream_fallback = "9.9.9.9";
    String travel_ap_ssid = TRAVEL_AP_SSID;
    String travel_ap_password = TRAVEL_AP_PASSWORD;

    // Home Wi-Fi set from the dashboard. When home_ssid is empty, the compiled-in
    // WIFI_SSID / STATIC_IP settings from config.h are used instead.
    String home_ssid = "";
    String home_password = "";
    String home_static_ip = "";   // empty = DHCP
    String home_gateway = "";
    String home_subnet = "";
};

struct UpstreamNetwork {
    String ssid;
    String password;
    uint32_t last_connected = 0;
};

// A name the user gave a device in the dashboard, keyed by its IP
struct DeviceName {
    String ip;
    String name;
};

struct CustomDnsRecord {
    String domain;
    String ip;
};

struct BlocklistFeed {
    String name;
    String url;
    bool enabled = true;
    uint32_t last_count = 0;
    uint32_t last_updated = 0;
    String last_error;
    String etag;
    String last_modified;
    String etag_url;
};

struct PersistedStats {
    uint32_t total = 0;
    uint32_t blocked = 0;
    uint32_t forwarded = 0;
    uint32_t cache_hits = 0;
    uint32_t local_dns = 0;
};

struct BlocklistCacheHeader {
    char magic[4];          // 'D', 'N', 'S', 'B'
    uint32_t version;       // 1
    uint32_t count;         // number of uint64_t hashes
    uint32_t timestamp;     // timestamp when generated
    uint32_t crc32;         // CRC32 checksum of hashes
};

class StorageManager {
public:
    static StorageManager& instance();

    bool begin();
    bool isSDAvailable() const { return _sdAvailable; }

    // Cache operations
    bool saveBlocklistCache(const uint64_t* hashes, size_t count, uint32_t timestamp);
    bool loadBlocklistCache(uint64_t*& out_hashes, size_t& out_count, size_t& out_capacity, uint32_t& out_timestamp);
    bool hasBlocklistCache() const;
    bool clearBlocklistCache();

    // Allowlist / Blacklist
    String loadAllowlist();
    bool saveAllowlist(const String& content);
    String loadBlacklist();
    bool saveBlacklist(const String& content);

    // Settings
    bool loadSettings(SystemSettings& settings);
    bool saveSettings(const SystemSettings& settings);

    // Pocket Travel Upstream Networks
    bool loadTravelNetworks(std::vector<UpstreamNetwork>& outList);
    bool saveTravelNetworks(const std::vector<UpstreamNetwork>& list);
    bool addOrUpdateTravelNetwork(const String& ssid, const String& password);
    bool updateTravelNetworkTimestamp(const String& ssid, uint32_t epoch);
    bool removeTravelNetwork(const String& ssid);
    bool clearTravelNetworks();

    // Configurable Blocklist Feeds (/feeds.json, seeded from BLOCKLIST_URLS[])
    bool loadFeeds(std::vector<BlocklistFeed>& outList);
    bool saveFeeds(const std::vector<BlocklistFeed>& list);
    bool updateFeedResults(const std::vector<BlocklistFeed>& results);

    // Local Custom DNS Records (e.g. nas.home -> 192.168.1.100)
    bool loadCustomDnsRecords(std::vector<CustomDnsRecord>& outList);
    bool saveCustomDnsRecords(const std::vector<CustomDnsRecord>& list);
    bool addCustomDnsRecord(const String& domain, const String& ip);
    bool removeCustomDnsRecord(const String& domain);
    bool resolveCustomRecord(const char* domain, IPAddress& outIp);

    // Device names shown in the dashboard (the DHCP server doesn't keep client hostnames)
    bool loadDeviceNames(std::vector<DeviceName>& outList);
    bool setDeviceName(const String& ip, const String& name); // empty name removes it

    // Persistent cumulative query counters (/stats.json)
    bool loadStats(PersistedStats& outStats);
    bool saveStats(const PersistedStats& stats);
    bool clearStats();

private:
    StorageManager();
    bool _sdAvailable = false;
    SPIClass _spiBus;

    std::vector<CustomDnsRecord> _customRecordsCache;
    SemaphoreHandle_t _customRecordsMutex = nullptr;

    // Settings and device names are read on every dashboard poll, so the last loaded or
    // saved copy is kept in memory. saveSettings/setDeviceName are the only writers.
    // Lock hierarchy: _cacheMutex -> _fsMutex (never reverse). _customRecordsMutex is leaf.
    SemaphoreHandle_t _cacheMutex = nullptr;
    mutable SemaphoreHandle_t _fsMutex = nullptr;
    SystemSettings _settingsCache;
    bool _settingsCached = false;
    std::vector<DeviceName> _deviceNamesCache;
    bool _deviceNamesCached = false;
    bool readSettingsFile(SystemSettings& settings);
    void readDeviceNamesLocked();

    bool loadTravelNetworksLocked(std::vector<UpstreamNetwork>& outList);
    bool saveTravelNetworksLocked(const std::vector<UpstreamNetwork>& list);
    bool loadCustomDnsRecordsLocked(std::vector<CustomDnsRecord>& outList);
    bool saveCustomDnsRecordsLocked(const std::vector<CustomDnsRecord>& list);
    bool loadFeedsLocked(std::vector<BlocklistFeed>& outList);
    bool saveFeedsLocked(const std::vector<BlocklistFeed>& list);
    static void seedDefaultFeeds(std::vector<BlocklistFeed>& outList);

    bool writeBlocklistCacheToFS(FS& fs, const BlocklistCacheHeader& header, const uint64_t* hashes,
                                 size_t count, bool allowTargetRemove, bool isLittleFs);
    bool readCacheHeader(FS& fs, BlocklistCacheHeader& outHeader);
    bool readBlocklistCacheFromFS(FS& fs, uint64_t*& out_hashes, size_t& out_count, size_t& out_capacity, uint32_t& out_timestamp);

    FS& getCacheFS();
    static uint32_t calculateCRC32(const uint8_t* data, size_t length, uint32_t prevCrc = 0);
};
