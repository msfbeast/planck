#pragma once
#include <Arduino.h>
#include <atomic>
#include <vector>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include "dns_client_addr.h"

enum QueryStatus : uint8_t {
    STATUS_BLOCKED = 0,
    STATUS_FORWARDED = 1,
    STATUS_CACHE_HIT = 2,
    STATUS_LOCAL_DNS = 3
};

struct QueryLogEntry {
    char domain[64];
    ClientIpKey client;
    uint16_t qtype;
    uint8_t status;
    uint32_t timestamp;
};

struct RecentQueryItem {
    char domain[64];
    char clientIp[48];
    char qtypeStr[8];
    uint8_t status;
    uint32_t timestamp;
};

struct TopDomainItem {
    char domain[64];
    uint32_t count;
};

// Lookups per client since boot, for the dashboard's Devices view
struct ClientCounter {
    ClientIpKey ip;         // isZero() = unused slot
    uint32_t total;
    uint32_t blocked;
    uint32_t lastSeenSec;
};

static const size_t MAX_TRACKED_CLIENTS = 32;

class StatsManager {
public:
    static StatsManager& instance();

    void begin();

    // Event recording (called from DNS task on Core 1)
    void recordBlocked(const char* domain, uint16_t qtype, const ClientIpKey& client = ClientIpKey::none());
    void recordForwarded(const char* domain, uint16_t qtype, const ClientIpKey& client = ClientIpKey::none());
    void recordCacheHit(const char* domain, uint16_t qtype, const ClientIpKey& client = ClientIpKey::none());
    void recordLocalDns(const char* domain, uint16_t qtype, const ClientIpKey& client = ClientIpKey::none());

    // Periodic / pre-restart persistence to LittleFS (flushes only when dirty)
    bool saveIfDirty(bool force = false);

    // Summary metrics
    uint32_t getTotalQueries();
    uint32_t getBlockedQueries();
    uint32_t getForwardedQueries();
    uint32_t getCacheHits();
    uint32_t getLocalDnsQueries();
    float getBlockedPercentage();
    float getCacheHitPercentage();

    // Query logs
    void getRecentQueries(std::vector<RecentQueryItem>& outList, size_t limit = 50);

    // Top 10 queries
    void getTopBlocked(std::vector<TopDomainItem>& outList, size_t limit = 10);
    void getTopQueried(std::vector<TopDomainItem>& outList, size_t limit = 10);

    // Per-client counters since boot (unused slots omitted)
    void getClientCounters(std::vector<ClientCounter>& outList);

    // Copies the rolling log, oldest first, into `out` (room for getLogCapacity() entries).
    // Copied under the lock so callers can aggregate it without stalling the DNS task.
    size_t snapshotLog(QueryLogEntry* out);
    size_t getLogCapacity() const { return _logCapacity; }

    // Reset stats if requested
    void resetStats();

private:
    StatsManager();
    ~StatsManager();

    SemaphoreHandle_t _mutex;
    std::atomic<uint32_t> _totalQueries{0};
    std::atomic<uint32_t> _blockedQueries{0};
    std::atomic<uint32_t> _forwardedQueries{0};
    std::atomic<uint32_t> _cacheHits{0};
    std::atomic<uint32_t> _localDnsQueries{0};
    std::atomic<bool> _dirty{false};
    uint32_t _lastSaveMs = 0;

    static const uint32_t STATS_SAVE_INTERVAL_MS = 15UL * 60UL * 1000UL;

    void recordEvent(const char* domain, uint16_t qtype, QueryStatus status, const ClientIpKey& client);
    void getTopDomains(bool blockedOnly, std::vector<TopDomainItem>& outList, size_t limit);

    // Rolling query log in PSRAM
    QueryLogEntry* _logBuffer = nullptr;
    size_t _logCapacity = 0;
    size_t _logHead = 0;
    size_t _logCount = 0;

    ClientCounter _clients[MAX_TRACKED_CLIENTS] = {};
    void addLogEntry(const char* domain, uint16_t qtype, uint8_t status, const ClientIpKey& client);
    void countClient(const ClientIpKey& client, bool blocked, uint32_t nowSec);

    void addLogEntry(const char* domain, uint16_t qtype, uint8_t status, uint32_t clientIp);
};
