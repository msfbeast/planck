#include "stats_manager.h"
#include "uptime.h"
#include "config.h"
#include "fnv1a.h"
#include <esp_heap_caps.h>
#include <string.h>
#include <algorithm>

StatsManager& StatsManager::instance() {
    static StatsManager inst;
    return inst;
}

StatsManager::StatsManager() {
    _mutex = xSemaphoreCreateMutex();
}

StatsManager::~StatsManager() {
    if (_logBuffer) {
        heap_caps_free(_logBuffer);
    }
    if (_mutex) {
        vSemaphoreDelete(_mutex);
    }
}

void StatsManager::begin() {
    _logCapacity = RECENT_LOG_CAPACITY;
    _logBuffer = static_cast<QueryLogEntry*>(heap_caps_malloc(_logCapacity * sizeof(QueryLogEntry), MALLOC_CAP_SPIRAM));
    if (!_logBuffer) {
        Serial.println("[Stats] Failed to allocate rolling log in PSRAM, falling back to internal RAM (200 entries)...");
        _logCapacity = 200;
        _logBuffer = static_cast<QueryLogEntry*>(malloc(_logCapacity * sizeof(QueryLogEntry)));
    } else {
        Serial.printf("[Stats] Allocated rolling query log for %u entries in PSRAM (%u bytes)\n",
                      (unsigned int)_logCapacity, (unsigned int)(_logCapacity * sizeof(QueryLogEntry)));
    }
    _logHead = 0;
    _logCount = 0;
}

void StatsManager::addLogEntry(const char* domain, uint16_t qtype, uint8_t status, uint32_t clientIp) {
    if (!_logBuffer || !domain) return;

    QueryLogEntry& entry = _logBuffer[_logHead];
    strncpy(entry.domain, domain, sizeof(entry.domain) - 1);
    entry.domain[sizeof(entry.domain) - 1] = '\0';
    entry.clientIp = clientIp;
    entry.qtype = qtype;
    entry.status = status;
    entry.timestamp = uptimeSeconds();
    countClient(clientIp, status == STATUS_BLOCKED, entry.timestamp);

    _logHead = (_logHead + 1) % _logCapacity;
    if (_logCount < _logCapacity) {
        _logCount++;
    }
}

// Called with _mutex held. When all slots are taken, the client seen least recently is replaced.
void StatsManager::countClient(uint32_t clientIp, bool blocked, uint32_t nowSec) {
    if (clientIp == 0) return;
    ClientCounter* slot = nullptr;
    ClientCounter* oldest = &_clients[0];
    for (auto& c : _clients) {
        if (c.ip == clientIp) {
            slot = &c;
            break;
        }
        if (c.ip == 0) {
            if (oldest->ip != 0) oldest = &c;
        } else if (oldest->ip != 0 && c.lastSeenSec < oldest->lastSeenSec) {
            oldest = &c;
        }
    }
    if (!slot) {
        slot = oldest;
        *slot = ClientCounter{};
        slot->ip = clientIp;
    }
    slot->total++;
    if (blocked) slot->blocked++;
    slot->lastSeenSec = nowSec;
}

void StatsManager::getClientCounters(std::vector<ClientCounter>& outList) {
    outList.clear();
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(50)) != pdTRUE) return;
    for (const auto& c : _clients) {
        if (c.ip != 0) outList.push_back(c);
    }
    xSemaphoreGive(_mutex);
}

size_t StatsManager::snapshotLog(QueryLogEntry* out) {
    if (!out || !_logBuffer) return 0;
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(50)) != pdTRUE) return 0;
    size_t count = _logCount;
    // Oldest entry sits at _logHead once the ring has wrapped, else at 0
    size_t start = (_logCount < _logCapacity) ? 0 : _logHead;
    size_t firstPart = std::min(count, _logCapacity - start);
    memcpy(out, _logBuffer + start, firstPart * sizeof(QueryLogEntry));
    memcpy(out + firstPart, _logBuffer, (count - firstPart) * sizeof(QueryLogEntry));
    xSemaphoreGive(_mutex);
    return count;
}

void StatsManager::recordBlocked(const char* domain, uint16_t qtype, uint32_t clientIp) {
    _totalQueries.fetch_add(1, std::memory_order_relaxed);
    _blockedQueries.fetch_add(1, std::memory_order_relaxed);
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
        addLogEntry(domain, qtype, STATUS_BLOCKED, clientIp);
        xSemaphoreGive(_mutex);
    }
}

void StatsManager::recordForwarded(const char* domain, uint16_t qtype, uint32_t clientIp) {
    _totalQueries.fetch_add(1, std::memory_order_relaxed);
    _forwardedQueries.fetch_add(1, std::memory_order_relaxed);
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
        addLogEntry(domain, qtype, STATUS_FORWARDED, clientIp);
        xSemaphoreGive(_mutex);
    }
}

void StatsManager::recordCacheHit(const char* domain, uint16_t qtype, uint32_t clientIp) {
    _totalQueries.fetch_add(1, std::memory_order_relaxed);
    _cacheHits.fetch_add(1, std::memory_order_relaxed);
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
        addLogEntry(domain, qtype, STATUS_CACHE_HIT, clientIp);
        xSemaphoreGive(_mutex);
    }
}

void StatsManager::recordLocalDns(const char* domain, uint16_t qtype, uint32_t clientIp) {
    _totalQueries.fetch_add(1, std::memory_order_relaxed);
    _localDnsQueries.fetch_add(1, std::memory_order_relaxed);
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
        addLogEntry(domain, qtype, STATUS_LOCAL_DNS, clientIp);
        xSemaphoreGive(_mutex);
    }
}

uint32_t StatsManager::getTotalQueries() {
    return _totalQueries.load(std::memory_order_relaxed);
}

uint32_t StatsManager::getBlockedQueries() {
    return _blockedQueries.load(std::memory_order_relaxed);
}

uint32_t StatsManager::getForwardedQueries() {
    return _forwardedQueries.load(std::memory_order_relaxed);
}

uint32_t StatsManager::getCacheHits() {
    return _cacheHits.load(std::memory_order_relaxed);
}

uint32_t StatsManager::getLocalDnsQueries() {
    return _localDnsQueries.load(std::memory_order_relaxed);
}

float StatsManager::getBlockedPercentage() {
    uint32_t total = _totalQueries.load(std::memory_order_relaxed);
    uint32_t blocked = _blockedQueries.load(std::memory_order_relaxed);
    if (total == 0) return 0.0f;
    return (static_cast<float>(blocked) * 100.0f) / static_cast<float>(total);
}

float StatsManager::getCacheHitPercentage() {
    uint32_t total = _totalQueries.load(std::memory_order_relaxed);
    uint32_t hits = _cacheHits.load(std::memory_order_relaxed);
    if (total == 0) return 0.0f;
    return (static_cast<float>(hits) * 100.0f) / static_cast<float>(total);
}

void StatsManager::getRecentQueries(std::vector<RecentQueryItem>& outList, size_t limit) {
    outList.clear();
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(50)) != pdTRUE) return;
    if (_logCount == 0 || !_logBuffer) {
        xSemaphoreGive(_mutex);
        return;
    }

    size_t count = std::min(limit, _logCount);
    outList.reserve(count);

    size_t idx = (_logHead == 0) ? (_logCapacity - 1) : (_logHead - 1);
    for (size_t i = 0; i < count; ++i) {
        const QueryLogEntry& entry = _logBuffer[idx];
        RecentQueryItem item;
        strncpy(item.domain, entry.domain, sizeof(item.domain) - 1);
        item.domain[sizeof(item.domain) - 1] = '\0';

        if (entry.clientIp != 0) {
            IPAddress ip(entry.clientIp);
            strncpy(item.clientIp, ip.toString().c_str(), sizeof(item.clientIp) - 1);
        } else {
            strncpy(item.clientIp, "Local", sizeof(item.clientIp) - 1);
        }
        item.clientIp[sizeof(item.clientIp) - 1] = '\0';

        item.status = entry.status;
        item.timestamp = entry.timestamp;

        if (entry.qtype == 1) strcpy(item.qtypeStr, "A");
        else if (entry.qtype == 28) strcpy(item.qtypeStr, "AAAA");
        else if (entry.qtype == 12) strcpy(item.qtypeStr, "PTR");
        else if (entry.qtype == 5) strcpy(item.qtypeStr, "CNAME");
        else if (entry.qtype == 15) strcpy(item.qtypeStr, "MX");
        else if (entry.qtype == 16) strcpy(item.qtypeStr, "TXT");
        else if (entry.qtype == 65) strcpy(item.qtypeStr, "HTTPS");
        else snprintf(item.qtypeStr, sizeof(item.qtypeStr), "%u", entry.qtype);

        outList.push_back(item);

        if (idx == 0) idx = _logCapacity - 1;
        else idx--;
    }
    xSemaphoreGive(_mutex);
}

void StatsManager::getTopDomains(bool blockedOnly, std::vector<TopDomainItem>& outList, size_t limit) {
    outList.clear();
    if (limit == 0) return;

    size_t cap = getLogCapacity();
    if (cap == 0) return;

    struct DomainRef {
        uint64_t hash;
        uint32_t idx;
    };

    // Scratch space lives in PSRAM (with small-cap internal RAM fallback) so aggregation never
    // holds _mutex or churns internal SRAM with std::unordered_map/std::string.
    QueryLogEntry* log = static_cast<QueryLogEntry*>(heap_caps_malloc(cap * sizeof(QueryLogEntry), MALLOC_CAP_SPIRAM));
    DomainRef* refs = static_cast<DomainRef*>(heap_caps_malloc(cap * sizeof(DomainRef), MALLOC_CAP_SPIRAM));
    if ((!log || !refs) && cap <= 200) {
        if (!log) log = static_cast<QueryLogEntry*>(malloc(cap * sizeof(QueryLogEntry)));
        if (!refs) refs = static_cast<DomainRef*>(malloc(cap * sizeof(DomainRef)));
    }
    if (!log || !refs) {
        if (log) heap_caps_free(log);
        if (refs) heap_caps_free(refs);
        return;
    }

    size_t count = snapshotLog(log);
    size_t n = 0;
    for (size_t i = 0; i < count; ++i) {
        if (log[i].domain[0] == '\0') continue;
        if (blockedOnly && log[i].status != STATUS_BLOCKED) continue;
        refs[n++] = {fnv1a64(log[i].domain), static_cast<uint32_t>(i)};
    }

    if (n > 0) {
        std::sort(refs, refs + n, [](const DomainRef& a, const DomainRef& b) {
            return a.hash < b.hash;
        });

        size_t numRuns = 0;
        for (size_t i = 0; i < n;) {
            size_t j = i + 1;
            while (j < n && refs[j].hash == refs[i].hash) j++;
            refs[numRuns++] = {static_cast<uint64_t>(j - i), refs[i].idx};
            i = j;
        }

        size_t topN = std::min(limit, numRuns);
        std::partial_sort(refs, refs + topN, refs + numRuns, [](const DomainRef& a, const DomainRef& b) {
            return a.hash > b.hash;
        });

        outList.reserve(topN);
        for (size_t i = 0; i < topN; ++i) {
            TopDomainItem item;
            strncpy(item.domain, log[refs[i].idx].domain, sizeof(item.domain) - 1);
            item.domain[sizeof(item.domain) - 1] = '\0';
            item.count = static_cast<uint32_t>(refs[i].hash);
            outList.push_back(item);
        }
    }

    heap_caps_free(refs);
    heap_caps_free(log);
}

void StatsManager::getTopBlocked(std::vector<TopDomainItem>& outList, size_t limit) {
    getTopDomains(true, outList, limit);
}

void StatsManager::getTopQueried(std::vector<TopDomainItem>& outList, size_t limit) {
    getTopDomains(false, outList, limit);
}

void StatsManager::resetStats() {
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
        _totalQueries.store(0, std::memory_order_relaxed);
        _blockedQueries.store(0, std::memory_order_relaxed);
        _forwardedQueries.store(0, std::memory_order_relaxed);
        _cacheHits.store(0, std::memory_order_relaxed);
        _localDnsQueries.store(0, std::memory_order_relaxed);
        _logHead = 0;
        _logCount = 0;
        memset(_clients, 0, sizeof(_clients));
        xSemaphoreGive(_mutex);
    }
}
