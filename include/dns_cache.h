#pragma once
#include <Arduino.h>
#include <stdint.h>
#include <stddef.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>

struct CacheEntry {
    uint64_t domain_hash;
    uint32_t stored_at_ms;
    uint32_t expires_at_ms;     // millis() when TTL expires
    uint16_t qtype;
    uint16_t qclass;
    uint16_t data_len;
    int16_t large_idx;          // -1 = stored in data[], >= 0 = index in PSRAM large pool
    int32_t hash_bucket;        // bucket index in _buckets (-1 = unlinked)
    int32_t lru_prev;           // intrusive LRU doubly-linked list (-1 = none)
    int32_t lru_next;           // also free-list next when !in_use
    uint8_t flags_key;          // bitmask of DNS_CACHE_FLAG_{RD,CD,DO}
    bool in_use;
    char domain[254];           // RFC 1035 max 253 chars + NUL
    uint8_t data[512];          // inline storage for <=512 B packets
};

class DnsCache {
public:
    static const size_t MAX_PACKET_SIZE = 1472;
    static const size_t INLINE_PACKET_SIZE = 512;

    static DnsCache& instance();

    void begin(size_t capacity = 512);

    /**
     * Attempts to find a cached answer matching (domain, qtype, qclass, flagsKey).
     * If found and not expired, rewrites txId and adjusts TTL across answer/authority/non-OPT
     * additional RRs, copies to outBuf and returns response length.
     * Returns 0 on cache miss.
     */
    size_t get(const char* domain, uint64_t domainHash, uint16_t qtype, uint16_t qclass,
               uint16_t clientTxId, uint8_t* outBuf, size_t outMaxLen, uint8_t flagsKey = 0);

    /**
     * Stores an upstream answer (or negative NXDOMAIN/NODATA response) with the given TTL.
     */
    void put(const char* domain, uint64_t domainHash, uint16_t qtype, uint16_t qclass,
             uint32_t ttlSec, const uint8_t* packet, size_t packetLen, uint8_t flagsKey = 0);

    void clear();
    size_t count();
    uint32_t evictions() const { return _evictions; }

private:
    DnsCache();
    ~DnsCache();

    void cleanup();
    void resetIndicesLocked();
    size_t hashBucket(uint64_t domainHash, uint16_t qtype, uint16_t qclass, uint8_t flagsKey) const;
    int32_t findSlotLocked(const char* domain, uint64_t domainHash, uint16_t qtype,
                           uint16_t qclass, uint8_t flagsKey) const;
    void insertBucketLocked(int32_t slotIdx);
    void maybeRehashLocked();
    void lruUnlinkLocked(int32_t idx);
    void lruPushFrontLocked(int32_t idx);
    void releaseSlotLocked(int32_t idx);
    int16_t allocateLargeSlotLocked(uint32_t now);

    SemaphoreHandle_t _mutex = nullptr;
    CacheEntry* _entries = nullptr;
    int32_t* _buckets = nullptr;
    uint8_t* _largePool = nullptr;
    int32_t* _largeOwners = nullptr;

    size_t _capacity = 0;
    size_t _bucketCount = 0;
    size_t _bucketMask = 0;
    size_t _largeCap = 0;
    size_t _tombstones = 0;
    int32_t _freeHead = -1;
    int32_t _lruHead = -1;
    int32_t _lruTail = -1;
    uint32_t _evictions = 0;
};
