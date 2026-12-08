#include "dns_cache.h"
#include "dns_protocol.h"
#include <esp_heap_caps.h>
#include <string.h>
#include <strings.h>
#include "time_utils.h"

DnsCache& DnsCache::instance() {
    static DnsCache inst;
    return inst;
}

DnsCache::DnsCache() {
    _mutex = xSemaphoreCreateMutex();
}

DnsCache::~DnsCache() {
    cleanup();
    if (_mutex) {
        vSemaphoreDelete(_mutex);
        _mutex = nullptr;
    }
}

void DnsCache::cleanup() {
    if (_entries) {
        heap_caps_free(_entries);
        _entries = nullptr;
    }
    if (_buckets) {
        heap_caps_free(_buckets);
        _buckets = nullptr;
    }
    if (_largePool) {
        heap_caps_free(_largePool);
        _largePool = nullptr;
    }
    if (_largeOwners) {
        heap_caps_free(_largeOwners);
        _largeOwners = nullptr;
    }
    _capacity = 0;
    _bucketCount = 0;
    _bucketMask = 0;
    _largeCap = 0;
    _tombstones = 0;
    _freeHead = -1;
    _lruHead = -1;
    _lruTail = -1;
}

void DnsCache::resetIndicesLocked() {
    for (size_t i = 0; i < _bucketCount; ++i) {
        _buckets[i] = -1;
    }
    for (size_t i = 0; i < _largeCap; ++i) {
        _largeOwners[i] = -1;
    }
    for (size_t i = 0; i < _capacity; ++i) {
        _entries[i].in_use = false;
        _entries[i].large_idx = -1;
        _entries[i].hash_bucket = -1;
        _entries[i].lru_prev = -1;
        _entries[i].lru_next = (i + 1 < _capacity) ? static_cast<int32_t>(i + 1) : -1;
    }
    _freeHead = (_capacity > 0) ? 0 : -1;
    _lruHead = -1;
    _lruTail = -1;
    _tombstones = 0;
}

void DnsCache::begin(size_t capacity) {
    cleanup();
    if (capacity == 0) capacity = 32;

    size_t bucketCount = 16;
    while (bucketCount < capacity * 2) {
        bucketCount <<= 1;
    }
    size_t largeCap = (capacity >= 4) ? (capacity / 4) : 1;

    bool inPsram = true;
    _entries = static_cast<CacheEntry*>(heap_caps_calloc(capacity, sizeof(CacheEntry), MALLOC_CAP_SPIRAM));
    _buckets = static_cast<int32_t*>(heap_caps_malloc(bucketCount * sizeof(int32_t), MALLOC_CAP_SPIRAM));
    _largePool = static_cast<uint8_t*>(heap_caps_malloc(largeCap * MAX_PACKET_SIZE, MALLOC_CAP_SPIRAM));
    _largeOwners = static_cast<int32_t*>(heap_caps_malloc(largeCap * sizeof(int32_t), MALLOC_CAP_SPIRAM));

    if (!_entries || !_buckets) {
        cleanup();
        inPsram = false;
        capacity = 32;
        bucketCount = 64;
        largeCap = 0;
        _entries = static_cast<CacheEntry*>(calloc(capacity, sizeof(CacheEntry)));
        _buckets = static_cast<int32_t*>(malloc(bucketCount * sizeof(int32_t)));
    } else if (!_largePool || !_largeOwners) {
        if (_largePool) { heap_caps_free(_largePool); _largePool = nullptr; }
        if (_largeOwners) { heap_caps_free(_largeOwners); _largeOwners = nullptr; }
        largeCap = 0;
    }

    if (!_entries || !_buckets) {
        cleanup();
        Serial.println("[Cache] Failed to allocate DNS cache!");
        return;
    }

    _capacity = capacity;
    _bucketCount = bucketCount;
    _bucketMask = bucketCount - 1;
    _largeCap = largeCap;
    _evictions = 0;
    resetIndicesLocked();

    if (inPsram) {
        Serial.printf("[Cache] Allocated %u DNS cache slots + %u large (1472 B) slots in PSRAM\n",
                      (unsigned int)_capacity, (unsigned int)_largeCap);
    } else {
        Serial.println("[Cache] Failed to allocate cache in PSRAM, using internal RAM (32 entries)...");
    }
}

size_t DnsCache::hashBucket(uint64_t domainHash, uint16_t qtype, uint16_t qclass, uint8_t flagsKey) const {
    uint64_t h = domainHash;
    h ^= (static_cast<uint64_t>(qtype) << 32) |
         (static_cast<uint64_t>(qclass) << 16) |
         static_cast<uint64_t>(flagsKey);
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ULL;
    h ^= h >> 33;
    return static_cast<size_t>(h) & _bucketMask;
}

int32_t DnsCache::findSlotLocked(const char* domain, uint64_t domainHash, uint16_t qtype,
                                 uint16_t qclass, uint8_t flagsKey) const {
    size_t b = hashBucket(domainHash, qtype, qclass, flagsKey);
    for (size_t step = 0; step < _bucketCount; ++step) {
        int32_t v = _buckets[b];
        if (v == -1) return -1;
        if (v >= 0) {
            const CacheEntry& e = _entries[v];
            if (e.in_use && e.domain_hash == domainHash && e.qtype == qtype &&
                e.qclass == qclass && e.flags_key == flagsKey &&
                strcasecmp(e.domain, domain) == 0) {
                return v;
            }
        }
        b = (b + 1) & _bucketMask;
    }
    return -1;
}

void DnsCache::maybeRehashLocked() {
    if (_tombstones <= _bucketCount / 4) return;
    for (size_t i = 0; i < _bucketCount; ++i) {
        _buckets[i] = -1;
    }
    _tombstones = 0;
    for (int32_t cur = _lruHead; cur != -1; cur = _entries[cur].lru_next) {
        CacheEntry& e = _entries[cur];
        size_t b = hashBucket(e.domain_hash, e.qtype, e.qclass, e.flags_key);
        while (_buckets[b] != -1) {
            b = (b + 1) & _bucketMask;
        }
        _buckets[b] = cur;
        e.hash_bucket = static_cast<int32_t>(b);
    }
}

void DnsCache::insertBucketLocked(int32_t slotIdx) {
    maybeRehashLocked();
    CacheEntry& e = _entries[slotIdx];
    size_t b = hashBucket(e.domain_hash, e.qtype, e.qclass, e.flags_key);
    for (size_t step = 0; step < _bucketCount; ++step) {
        int32_t v = _buckets[b];
        if (v == -1 || v == -2) {
            if (v == -2 && _tombstones > 0) _tombstones--;
            _buckets[b] = slotIdx;
            e.hash_bucket = static_cast<int32_t>(b);
            return;
        }
        b = (b + 1) & _bucketMask;
    }
}

void DnsCache::lruUnlinkLocked(int32_t idx) {
    CacheEntry& e = _entries[idx];
    if (e.lru_prev != -1) {
        _entries[e.lru_prev].lru_next = e.lru_next;
    } else if (_lruHead == idx) {
        _lruHead = e.lru_next;
    }
    if (e.lru_next != -1) {
        _entries[e.lru_next].lru_prev = e.lru_prev;
    } else if (_lruTail == idx) {
        _lruTail = e.lru_prev;
    }
    e.lru_prev = -1;
    e.lru_next = -1;
}

void DnsCache::lruPushFrontLocked(int32_t idx) {
    CacheEntry& e = _entries[idx];
    e.lru_prev = -1;
    e.lru_next = _lruHead;
    if (_lruHead != -1) {
        _entries[_lruHead].lru_prev = idx;
    } else {
        _lruTail = idx;
    }
    _lruHead = idx;
}

void DnsCache::releaseSlotLocked(int32_t idx) {
    CacheEntry& e = _entries[idx];
    if (!e.in_use) return;
    if (e.hash_bucket >= 0 && static_cast<size_t>(e.hash_bucket) < _bucketCount &&
        _buckets[e.hash_bucket] == idx) {
        _buckets[e.hash_bucket] = -2;
        _tombstones++;
    }
    e.hash_bucket = -1;
    lruUnlinkLocked(idx);
    if (e.large_idx >= 0 && static_cast<size_t>(e.large_idx) < _largeCap && _largeOwners) {
        _largeOwners[e.large_idx] = -1;
    }
    e.large_idx = -1;
    e.in_use = false;
    e.lru_next = _freeHead;
    _freeHead = idx;
}

int16_t DnsCache::allocateLargeSlotLocked(uint32_t now) {
    if (_largeCap == 0 || !_largePool || !_largeOwners) return -1;

    for (size_t i = 0; i < _largeCap; ++i) {
        if (_largeOwners[i] < 0) return static_cast<int16_t>(i);
    }
    for (size_t i = 0; i < _largeCap; ++i) {
        int32_t owner = _largeOwners[i];
        if (owner >= 0 && millisReached(now, _entries[owner].expires_at_ms)) {
            releaseSlotLocked(owner);
            return static_cast<int16_t>(i);
        }
    }
    for (int32_t cur = _lruTail; cur != -1; cur = _entries[cur].lru_prev) {
        if (_entries[cur].in_use && _entries[cur].large_idx >= 0) {
            int16_t idx = _entries[cur].large_idx;
            releaseSlotLocked(cur);
            _evictions++;
            return idx;
        }
    }
    return -1;
}

size_t DnsCache::get(const char* domain, uint64_t domainHash, uint16_t qtype, uint16_t qclass,
                     uint16_t clientTxId, uint8_t* outBuf, size_t outMaxLen, uint8_t flagsKey) {
    if (!_entries || !_buckets || !_mutex || !domain || !outBuf || outMaxLen == 0) return 0;

    uint32_t now = millis();
    size_t resultLen = 0;

    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(10)) != pdTRUE) return 0;

    int32_t idx = findSlotLocked(domain, domainHash, qtype, qclass, flagsKey);
    if (idx >= 0) {
        CacheEntry& e = _entries[idx];
        if (millisReached(now, e.expires_at_ms)) {
            releaseSlotLocked(idx);
        } else if (e.data_len >= sizeof(DnsHeader) && e.data_len <= outMaxLen) {
            const uint8_t* src = (e.large_idx >= 0 && _largePool)
                                     ? (_largePool + static_cast<size_t>(e.large_idx) * MAX_PACKET_SIZE)
                                     : e.data;
            memcpy(outBuf, src, e.data_len);
            resultLen = e.data_len;

            outBuf[0] = static_cast<uint8_t>((clientTxId >> 8) & 0xFF);
            outBuf[1] = static_cast<uint8_t>(clientTxId & 0xFF);

            uint32_t elapsedSec = (now - e.stored_at_ms) / 1000UL;
            DnsProtocol::rewriteCachedTTLs(outBuf, resultLen, elapsedSec);

            lruUnlinkLocked(idx);
            lruPushFrontLocked(idx);
        }
    }

    xSemaphoreGive(_mutex);
    return resultLen;
}

void DnsCache::put(const char* domain, uint64_t domainHash, uint16_t qtype, uint16_t qclass,
                   uint32_t ttlSec, const uint8_t* packet, size_t packetLen, uint8_t flagsKey) {
    if (!_entries || !_buckets || !_mutex || !domain || !packet ||
        packetLen < sizeof(DnsHeader) || packetLen > MAX_PACKET_SIZE) {
        return;
    }

    size_t domLen = strlen(domain);
    if (domLen >= sizeof(CacheEntry::domain)) return;

    // Constrain TTL (keeps expires_at_ms safely within millisReached 24.8-day window)
    if (ttlSec < 5) ttlSec = 5;
    if (ttlSec > 86400) ttlSec = 86400; // max 24 hours

    uint32_t now = millis();
    uint32_t expiresAt = now + (ttlSec * 1000UL);
    const bool needsLarge = (packetLen > INLINE_PACKET_SIZE);

    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(20)) != pdTRUE) return;

    int32_t slotIdx = findSlotLocked(domain, domainHash, qtype, qclass, flagsKey);
    if (slotIdx >= 0) {
        CacheEntry& entry = _entries[slotIdx];
        if (needsLarge) {
            if (entry.large_idx < 0) {
                int16_t li = allocateLargeSlotLocked(now);
                if (li < 0) {
                    xSemaphoreGive(_mutex);
                    return;
                }
                entry.large_idx = li;
                _largeOwners[li] = slotIdx;
            }
        } else if (entry.large_idx >= 0) {
            _largeOwners[entry.large_idx] = -1;
            entry.large_idx = -1;
        }
        lruUnlinkLocked(slotIdx);
        lruPushFrontLocked(slotIdx);
    } else {
        int16_t largeIdx = -1;
        if (needsLarge) {
            largeIdx = allocateLargeSlotLocked(now);
            if (largeIdx < 0) {
                xSemaphoreGive(_mutex);
                return;
            }
        }

        if (_freeHead == -1 && _lruTail != -1) {
            releaseSlotLocked(_lruTail);
            _evictions++;
        }
        if (_freeHead == -1) {
            if (largeIdx >= 0) _largeOwners[largeIdx] = -1;
            xSemaphoreGive(_mutex);
            return;
        }

        slotIdx = _freeHead;
        _freeHead = _entries[slotIdx].lru_next;

        CacheEntry& entry = _entries[slotIdx];
        entry.domain_hash = domainHash;
        entry.qtype = qtype;
        entry.qclass = qclass;
        entry.flags_key = flagsKey;
        entry.large_idx = largeIdx;
        if (largeIdx >= 0) _largeOwners[largeIdx] = slotIdx;
        memcpy(entry.domain, domain, domLen + 1);
        entry.in_use = true;
        insertBucketLocked(slotIdx);
        lruPushFrontLocked(slotIdx);
    }

    CacheEntry& entry = _entries[slotIdx];
    uint8_t* dst = (entry.large_idx >= 0 && _largePool)
                       ? (_largePool + static_cast<size_t>(entry.large_idx) * MAX_PACKET_SIZE)
                       : entry.data;
    memcpy(dst, packet, packetLen);
    entry.data_len = static_cast<uint16_t>(packetLen);
    entry.stored_at_ms = now;
    entry.expires_at_ms = expiresAt;

    xSemaphoreGive(_mutex);
}

void DnsCache::clear() {
    if (!_mutex) return;
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
        if (_entries && _buckets) {
            resetIndicesLocked();
        }
        xSemaphoreGive(_mutex);
    }
}

size_t DnsCache::count() {
    if (!_entries || !_mutex) return 0;
    size_t cnt = 0;
    uint32_t now = millis();
    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
        for (int32_t cur = _lruHead; cur != -1; cur = _entries[cur].lru_next) {
            if (_entries[cur].in_use && !millisReached(now, _entries[cur].expires_at_ms)) {
                cnt++;
            }
        }
        xSemaphoreGive(_mutex);
    }
    return cnt;
}
