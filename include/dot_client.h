#pragma once
#include <Arduino.h>
#include <atomic>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/semphr.h>

// DNS-over-TLS (RFC 7858) to the configured resolvers, so the network Planck sits on (an ISP,
// a hotel) can't read or tamper with the lookups it forwards. It runs on its own task on
// Core 0: TLS handshakes are slow and blocking, and must never stall the DNS task. Queries and
// replies cross between the tasks through queues in PSRAM.
//
// It's best effort by design. The connection is kept open (a TLS handshake takes ~2 s here, so
// lookups can't wait for one); whenever it isn't up (switched off, a resolver whose certificate
// name Planck doesn't know, reconnecting, a hotel sign-in page) the DNS task sends that lookup
// as plain DNS straight away, so the network never waits on TLS or loses DNS.
class DotClient {
public:
    static DotClient& instance();

    bool begin();
    void setEnabled(bool on);
    bool isEnabled() const { return _enabled.load(); }
    // Looks up the certificate names for these resolver IPs (only well-known providers)
    void setResolvers(const char* primaryIp, const char* fallbackIp);

    // ---- Called from the DNS task ----
    // True when a query sent now would go over TLS
    bool usable() const;
    // Queues a query (already ID-rewritten) for the TLS connection. False if it can't be queued.
    bool submit(const uint8_t* query, size_t len, uint32_t* outEpoch = nullptr);
    // Copies one reply into buf (at most cap bytes; replies longer than MAX_REPLY arrive truncated
    // with TC set). Returns its length, or 0 when no reply is waiting.
    size_t takeReply(uint8_t* buf, size_t cap);
    // Pops one upstream_tx_id that was dropped before reaching _rxQueue (disconnect/full rxQueue)
    bool takeDroppedTxId(uint16_t& outTxId);
    // Active TLS session epoch (0 when disconnected)
    uint32_t activeEpoch() const { return _activeEpoch.load(std::memory_order_acquire); }
    // Marks one active TLS transaction as completed by reply (without counting a fallback)
    void noteReply();
    // A TLS query timed out (or was evicted) and won't be answered via takeReply
    void noteFallback();
    // Queries handed over but not yet answered, so the DNS task can poll more often
    bool busy() const { return _inFlight.load() > 0; }

    struct Status {
        bool enabled;
        bool available;      // a resolver with a known certificate name is configured
        bool connected;
        bool backingOff;     // the last connection failed; retrying later
        bool paused;         // retained for API compatibility (mbedTLS lives in PSRAM)
        char server[40];     // certificate name of the resolver in use
        uint32_t tlsQueries;
        uint32_t fallbacks;
        uint32_t failures;
        uint32_t plainForSec;  // how long lookups have gone out plain while TLS was wanted
    };
    Status status() const;

    static const size_t MAX_QUERY = 1500;
    static const size_t MAX_REPLY = 4096;

private:
    DotClient() = default;
    static void taskEntry(void* arg);
    void taskLoop();
    void cleanupInit();
    struct esp_tls* openTlsConnection(int serverIndex, uint32_t timeoutMs, int& outFd);
    bool connect(int serverIndex);
    void disconnect();
    void drainTxQueue();
    void pushDroppedTxId(uint16_t txId);
    bool sendQueued(bool waitIfIdle);
    bool readReplies(bool& idleClosedLowPower);
    bool readExact(uint8_t* buf, size_t len);
    bool sendKeepalive();
    bool writeAll(const uint8_t* data, size_t len);
    bool waitSocket(bool forWrite, uint32_t started);
    void decrementInFlight();

    struct QueryItem { uint16_t len; uint8_t data[MAX_QUERY]; };
    struct ReplyItem { uint16_t len; uint8_t data[MAX_REPLY]; };

    QueueHandle_t _txQueue = nullptr;
    QueueHandle_t _rxQueue = nullptr;
    QueueHandle_t _droppedTxQueue = nullptr;
    mutable SemaphoreHandle_t _mutex = nullptr; // guards resolver strings & backoff/server state
    uint8_t* _frameBuf = nullptr;               // one whole TLS reply (up to 64 KB), in PSRAM
    uint8_t* _txFrameBuf = nullptr;             // 2 + MAX_QUERY staging buffer, in PSRAM
    QueryItem* _submitItem = nullptr;           // DNS task staging buffer, in PSRAM
    QueryItem* _sendItem = nullptr;             // DoT task staging buffer, in PSRAM
    ReplyItem* _takeReplyItem = nullptr;        // DNS task staging buffer, in PSRAM
    ReplyItem* _readReplyItem = nullptr;        // DoT task staging buffer, in PSRAM

    std::atomic<bool> _initialized{false};
    std::atomic<bool> _enabled{true};
    std::atomic<bool> _connected{false};
    std::atomic<bool> _resolversChanged{false};
    std::atomic<bool> _pausedForDownload{false};
    std::atomic<int32_t> _inFlight{0};
    std::atomic<uint32_t> _activeEpoch{0};
    uint32_t _nextEpoch = 0;
    std::atomic<uint32_t> _tlsQueries{0};
    std::atomic<uint32_t> _fallbacks{0};
    std::atomic<uint32_t> _failures{0};

    uint32_t _plainSince = 0;         // uptime (s) since TLS has been wanted but not connected
    const char* _closeReason = "";    // why the last connection ended, for the log
    int _closeCode = 0;
    uint32_t _retryAtMs = 0;          // backoff after a failed connection (0 = none)
    uint32_t _consecutiveFailures = 0;
    uint32_t _fallbackSinceMs = 0;    // millis() when fallback server became active
    uint32_t _lastActivityMs = 0;
    uint16_t _keepaliveId = 0;        // reply to our own keepalive lookup, dropped on arrival
    int _server = 0;                  // 0 = primary, 1 = fallback

    char _hosts[2][40] = {{0}, {0}};  // certificate names, "" when unknown
    char _ips[2][16] = {{0}, {0}};

    struct esp_tls* _tls = nullptr;
    int _fd = -1;
};
