#include "dot_client.h"
#include "config.h"
#include "dns_protocol.h"
#include "wifi_manager.h"
#include "blocklist_manager.h"
#include "battery_manager.h"
#include "time_utils.h"
#include "uptime.h"
#include <WiFi.h>
#include <esp_tls.h>
#include <esp_crt_bundle.h>
#include <esp_heap_caps.h>
#include <esp_random.h>
#include <freertos/idf_additions.h>
#include <lwip/sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <fcntl.h>
#include <string.h>
#include <time.h>

// Certificate names of well-known resolvers. DoT is only used for these: an IP alone can't be
// checked against a certificate, so an unknown resolver gets plain DNS.
static const struct { const char* ip; const char* host; } KNOWN_RESOLVERS[] = {
    {"1.1.1.1", "cloudflare-dns.com"},          {"1.0.0.1", "cloudflare-dns.com"},
    {"1.1.1.2", "security.cloudflare-dns.com"}, {"1.0.0.2", "security.cloudflare-dns.com"},
    {"1.1.1.3", "family.cloudflare-dns.com"},   {"1.0.0.3", "family.cloudflare-dns.com"},
    {"9.9.9.9", "dns.quad9.net"},               {"149.112.112.112", "dns.quad9.net"},
    {"8.8.8.8", "dns.google"},                  {"8.8.4.4", "dns.google"},
    {"94.140.14.14", "dns.adguard-dns.com"},    {"94.140.15.15", "dns.adguard-dns.com"},
};

#ifdef PLANCK_DOT_PORT
static const uint16_t DOT_PORT = PLANCK_DOT_PORT;  // test builds: a port nothing answers on, like a blocking network
#else
static const uint16_t DOT_PORT = 853;
#endif
static const size_t TX_DEPTH = 32;
static const size_t RX_DEPTH = 32;
static const uint32_t CONNECT_TIMEOUT_MS = 5000;
static const uint32_t PROBE_CONNECT_TIMEOUT_MS = 2000;
static const uint32_t IO_TIMEOUT_MS = 2000;
static const uint32_t KEEPALIVE_IDLE_MS = 6000;        // Cloudflare closes idle connections after ~10 s
static const uint32_t PRIMARY_PROBE_INTERVAL_MS = 5UL * 60UL * 1000UL;
static const uint32_t MAX_BACKOFF_MS = 10UL * 60UL * 1000UL;

namespace {

int compareX509Time(const mbedtls_x509_time& a, const mbedtls_x509_time& b) {
    if (a.year != b.year) return (a.year < b.year) ? -1 : 1;
    if (a.mon != b.mon) return (a.mon < b.mon) ? -1 : 1;
    if (a.day != b.day) return (a.day < b.day) ? -1 : 1;
    if (a.hour != b.hour) return (a.hour < b.hour) ? -1 : 1;
    if (a.min != b.min) return (a.min < b.min) ? -1 : 1;
    if (a.sec != b.sec) return (a.sec < b.sec) ? -1 : 1;
    return 0;
}

// Enforce X.509 notBefore/notAfter once SNTP has synced wall-clock time, closing the gap
// where prebuilt Arduino mbedTLS compiles without MBEDTLS_HAVE_TIME_DATE.
bool verifyPeerCertValidity(struct esp_tls* tls, const char* host, const char* ip) {
    time_t nowEpoch = time(nullptr);
    if (nowEpoch <= 1700000000) {
        return true;
    }
    void* rawSsl = esp_tls_get_ssl_context(tls);
    if (!rawSsl) return false;
    const mbedtls_ssl_context* ssl = static_cast<const mbedtls_ssl_context*>(rawSsl);
    const mbedtls_x509_crt* peer = mbedtls_ssl_get_peer_cert(ssl);
    if (!peer) {
        Serial.printf("[DoT] Missing peer certificate for %s (%s).\n", host, ip);
        return false;
    }
    struct tm utcTm;
    if (!gmtime_r(&nowEpoch, &utcTm)) return false;
    mbedtls_x509_time nowTime = {
        utcTm.tm_year + 1900,
        utcTm.tm_mon + 1,
        utcTm.tm_mday,
        utcTm.tm_hour,
        utcTm.tm_min,
        utcTm.tm_sec
    };
    for (const mbedtls_x509_crt* crt = peer; crt != nullptr; crt = crt->next) {
        if (compareX509Time(nowTime, crt->valid_from) < 0 ||
            compareX509Time(nowTime, crt->valid_to) > 0) {
            Serial.printf("[DoT] Certificate expired or not yet valid for %s (%s): "
                          "valid %04d-%02d-%02d..%04d-%02d-%02d, now %04d-%02d-%02d.\n",
                          host, ip,
                          crt->valid_from.year, crt->valid_from.mon, crt->valid_from.day,
                          crt->valid_to.year, crt->valid_to.mon, crt->valid_to.day,
                          nowTime.year, nowTime.mon, nowTime.day);
            return false;
        }
    }
    return true;
}

} // namespace

DotClient& DotClient::instance() {
    static DotClient inst;
    return inst;
}

void DotClient::cleanupInit() {
    if (_readReplyItem) { heap_caps_free(_readReplyItem); _readReplyItem = nullptr; }
    if (_takeReplyItem) { heap_caps_free(_takeReplyItem); _takeReplyItem = nullptr; }
    if (_sendItem)      { heap_caps_free(_sendItem);      _sendItem = nullptr; }
    if (_submitItem)    { heap_caps_free(_submitItem);    _submitItem = nullptr; }
    if (_txFrameBuf)    { heap_caps_free(_txFrameBuf);    _txFrameBuf = nullptr; }
    if (_frameBuf)      { heap_caps_free(_frameBuf);      _frameBuf = nullptr; }
    if (_droppedTxQueue) { vQueueDelete(_droppedTxQueue); _droppedTxQueue = nullptr; }
    if (_rxQueue)        { vQueueDelete(_rxQueue);        _rxQueue = nullptr; }
    if (_txQueue)        { vQueueDelete(_txQueue);        _txQueue = nullptr; }
    if (_mutex)          { vSemaphoreDelete(_mutex);      _mutex = nullptr; }
}

bool DotClient::begin() {
    _plainSince = uptimeSeconds();
    _mutex = xSemaphoreCreateMutex();
    _txQueue = xQueueCreateWithCaps(TX_DEPTH, sizeof(QueryItem), MALLOC_CAP_SPIRAM);
    _rxQueue = xQueueCreateWithCaps(RX_DEPTH, sizeof(ReplyItem), MALLOC_CAP_SPIRAM);
    _droppedTxQueue = xQueueCreateWithCaps(MAX_IN_FLIGHT_QUERIES, sizeof(uint16_t), MALLOC_CAP_SPIRAM);
    _frameBuf = static_cast<uint8_t*>(heap_caps_malloc(65536, MALLOC_CAP_SPIRAM));
    _txFrameBuf = static_cast<uint8_t*>(heap_caps_malloc(2 + MAX_QUERY, MALLOC_CAP_SPIRAM));
    _submitItem = static_cast<QueryItem*>(heap_caps_malloc(sizeof(QueryItem), MALLOC_CAP_SPIRAM));
    _sendItem = static_cast<QueryItem*>(heap_caps_malloc(sizeof(QueryItem), MALLOC_CAP_SPIRAM));
    _takeReplyItem = static_cast<ReplyItem*>(heap_caps_malloc(sizeof(ReplyItem), MALLOC_CAP_SPIRAM));
    _readReplyItem = static_cast<ReplyItem*>(heap_caps_malloc(sizeof(ReplyItem), MALLOC_CAP_SPIRAM));

    if (!_mutex || !_txQueue || !_rxQueue || !_droppedTxQueue || !_frameBuf ||
        !_txFrameBuf || !_submitItem || !_sendItem || !_takeReplyItem || !_readReplyItem) {
        Serial.println("[DoT] Out of memory; encrypted DNS disabled.");
        cleanupInit();
        _initialized.store(false);
        _enabled.store(false);
        return false;
    }
    // Core 0, below the DNS task's priority; a TLS handshake needs a roomy stack
    if (xTaskCreatePinnedToCore(taskEntry, "DotClient", 12288, this, 2, nullptr, 0) != pdPASS) {
        Serial.println("[DoT] Failed to start task; encrypted DNS disabled.");
        cleanupInit();
        _initialized.store(false);
        _enabled.store(false);
        return false;
    }
    _initialized.store(true);
    return true;
}

void DotClient::setEnabled(bool on) {
    if (on && !_initialized.load()) {
        _enabled.store(false);
        Serial.println("[DoT] Cannot enable encrypted DNS (not initialized).");
        return;
    }
    _enabled.store(on);
    Serial.printf("[DoT] Encrypted DNS %s.\n", on ? "on" : "off");
}

void DotClient::setResolvers(const char* primaryIp, const char* fallbackIp) {
    if (!_mutex) return;
    const char* ips[2] = {primaryIp ? primaryIp : "", fallbackIp ? fallbackIp : ""};

    xSemaphoreTake(_mutex, portMAX_DELAY);
    if (strcmp(ips[0], _ips[0]) == 0 && strcmp(ips[1], _ips[1]) == 0) {
        xSemaphoreGive(_mutex);
        return;
    }
    for (int i = 0; i < 2; ++i) {
        strncpy(_ips[i], ips[i], sizeof(_ips[i]) - 1);
        _ips[i][sizeof(_ips[i]) - 1] = '\0';
        _hosts[i][0] = '\0';
        for (const auto& k : KNOWN_RESOLVERS) {
            if (strcmp(k.ip, _ips[i]) == 0) {
                strncpy(_hosts[i], k.host, sizeof(_hosts[i]) - 1);
                _hosts[i][sizeof(_hosts[i]) - 1] = '\0';
                break;
            }
        }
    }
    _retryAtMs = 0;
    _consecutiveFailures = 0;
    _server = 0;
    _fallbackSinceMs = 0;
    _resolversChanged.store(true);
    char h0[40], h1[40], ip0[16], ip1[16];
    memcpy(h0, _hosts[0], sizeof(h0));
    memcpy(h1, _hosts[1], sizeof(h1));
    memcpy(ip0, _ips[0], sizeof(ip0));
    memcpy(ip1, _ips[1], sizeof(ip1));
    xSemaphoreGive(_mutex);

    Serial.printf("[DoT] Resolvers: %s (%s), %s (%s)\n",
                  ip0, h0[0] ? h0 : "no TLS name",
                  ip1, h1[0] ? h1 : "no TLS name");
}

bool DotClient::usable() const {
    if (!_initialized.load() || !_enabled.load() || !_txQueue || !_connected.load() || !_mutex) {
        return false;
    }
    if (WiFi.status() != WL_CONNECTED) return false;
    // A hotel sign-in page needs plain DNS to load (and port 853 is usually blocked until then)
    if (WifiManager::instance().isCaptivePortalDetected()) return false;
    if (BlocklistManager::instance().isPortalLoginActive()) return false;

    if (xSemaphoreTake(_mutex, pdMS_TO_TICKS(5)) != pdTRUE) return false;
    bool hasHost = (_hosts[0][0] != '\0') || (_hosts[1][0] != '\0');
    bool backingOff = (_retryAtMs != 0 && !millisReached(millis(), _retryAtMs));
    xSemaphoreGive(_mutex);

    return hasHost && !backingOff;
}

bool DotClient::submit(const uint8_t* query, size_t len, uint32_t* outEpoch) {
    uint32_t epoch = _activeEpoch.load(std::memory_order_acquire);
    if (epoch == 0 || !usable() || !_submitItem || !query || len == 0 || len > MAX_QUERY) {
        return false;
    }
    _submitItem->len = static_cast<uint16_t>(len);
    memcpy(_submitItem->data, query, len);

    // Increment _inFlight before enqueuing so Core 0 never finishes/drops before the count reflects it
    _inFlight.fetch_add(1, std::memory_order_acq_rel);
    if (xQueueSend(_txQueue, _submitItem, 0) != pdTRUE) {
        decrementInFlight();
        return false;
    }
    if (outEpoch) *outEpoch = epoch;
    return true;
}

void DotClient::decrementInFlight() {
    int32_t cur = _inFlight.load(std::memory_order_relaxed);
    while (cur > 0 && !_inFlight.compare_exchange_weak(cur, cur - 1, std::memory_order_relaxed)) {
    }
}

size_t DotClient::takeReply(uint8_t* buf, size_t cap) {
    if (!_rxQueue || !_takeReplyItem) return 0;
    if (xQueueReceive(_rxQueue, _takeReplyItem, 0) != pdTRUE) return 0;
    size_t n = _takeReplyItem->len < cap ? _takeReplyItem->len : cap;
    memcpy(buf, _takeReplyItem->data, n);
    return n;
}

bool DotClient::takeDroppedTxId(uint16_t& outTxId) {
    if (!_droppedTxQueue) return false;
    return xQueueReceive(_droppedTxQueue, &outTxId, 0) == pdTRUE;
}

void DotClient::pushDroppedTxId(uint16_t txId) {
    if (_droppedTxQueue) {
        xQueueSend(_droppedTxQueue, &txId, 0);
    }
}

void DotClient::drainTxQueue() {
    if (!_txQueue || !_sendItem) return;
    while (xQueueReceive(_txQueue, _sendItem, 0) == pdTRUE) {
        if (_sendItem->len >= 2) {
            uint16_t txId = (static_cast<uint16_t>(_sendItem->data[0]) << 8) | _sendItem->data[1];
            pushDroppedTxId(txId);
        }
    }
}

void DotClient::noteReply() {
    decrementInFlight();
}

void DotClient::noteFallback() {
    _fallbacks.fetch_add(1, std::memory_order_relaxed);
    decrementInFlight();
}

DotClient::Status DotClient::status() const {
    Status s{};
    s.enabled = _enabled.load();
    s.connected = _connected.load();
    s.paused = _pausedForDownload.load();
    s.tlsQueries = _tlsQueries.load();
    s.fallbacks = _fallbacks.load();
    s.failures = _failures.load();

    if (_mutex && xSemaphoreTake(_mutex, pdMS_TO_TICKS(20)) == pdTRUE) {
        s.available = (_hosts[0][0] != '\0') || (_hosts[1][0] != '\0');
        s.backingOff = (_retryAtMs != 0 && !millisReached(millis(), _retryAtMs));
        const char* host = _hosts[_server][0] ? _hosts[_server]
                                               : (_hosts[0][0] ? _hosts[0] : _hosts[1]);
        strncpy(s.server, host, sizeof(s.server) - 1);
        s.server[sizeof(s.server) - 1] = '\0';
        uint32_t plainSince = _plainSince;
        xSemaphoreGive(_mutex);
        uint32_t nowSec = uptimeSeconds();
        s.plainForSec = s.connected ? 0 : (nowSec >= plainSince ? nowSec - plainSince : 0);
    }
    return s;
}

// ---------------------------------------------------------------- task side

void DotClient::taskEntry(void* arg) {
    static_cast<DotClient*>(arg)->taskLoop();
}

void DotClient::disconnect() {
    bool wasConnected = _connected.exchange(false);
    if (wasConnected && _mutex) {
        xSemaphoreTake(_mutex, portMAX_DELAY);
        _plainSince = uptimeSeconds();
        xSemaphoreGive(_mutex);
    }
    if (_tls) {
        esp_tls_conn_destroy(_tls);
        _tls = nullptr;
    }
    _fd = -1;
    _activeEpoch.store(0, std::memory_order_release);
}

struct esp_tls* DotClient::openTlsConnection(int serverIndex, uint32_t timeoutMs, int& outFd) {
    outFd = -1;
    char ip[16], host[40];
    xSemaphoreTake(_mutex, portMAX_DELAY);
    memcpy(ip, _ips[serverIndex], sizeof(ip));
    memcpy(host, _hosts[serverIndex], sizeof(host));
    xSemaphoreGive(_mutex);
    if (!host[0] || !ip[0]) return nullptr;

    esp_tls_cfg_t cfg = {};
    cfg.crt_bundle_attach = esp_crt_bundle_attach;  // verify against the built-in root CAs
    cfg.common_name = host;                         // SNI, and the name the certificate must match
    cfg.timeout_ms = static_cast<int>(timeoutMs);

    uint32_t started = millis();
    esp_tls_t* tls = esp_tls_init();
    if (!tls) return nullptr;
    if (esp_tls_conn_new_sync(ip, strlen(ip), DOT_PORT, &cfg, tls) != 1) {
        Serial.printf("[DoT] Couldn't connect to %s (%s) on port %u.\n", host, ip, (unsigned int)DOT_PORT);
        esp_tls_conn_destroy(tls);
        return nullptr;
    }
    if (!verifyPeerCertValidity(tls, host, ip)) {
        esp_tls_conn_destroy(tls);
        return nullptr;
    }
    if (esp_tls_get_conn_sockfd(tls, &outFd) != ESP_OK || outFd < 0) {
        esp_tls_conn_destroy(tls);
        outFd = -1;
        return nullptr;
    }
    // Non-blocking from here: TLS records that aren't DNS data (e.g. TLS 1.3 session tickets)
    // make the socket readable without a reply to read, and must not stall the task
    int flags = fcntl(outFd, F_GETFL, 0);
    if (flags >= 0) fcntl(outFd, F_SETFL, flags | O_NONBLOCK);
    int one = 1;
    setsockopt(outFd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    Serial.printf("[DoT] Connected to %s (%s) in %u ms.\n", host, ip, (unsigned int)(millis() - started));
    return tls;
}

bool DotClient::connect(int serverIndex) {
    int fd = -1;
    esp_tls_t* tls = openTlsConnection(serverIndex, CONNECT_TIMEOUT_MS, fd);
    if (!tls) return false;

    _tls = tls;
    _fd = fd;

    xSemaphoreTake(_mutex, portMAX_DELAY);
    _server = serverIndex;
    _consecutiveFailures = 0;
    _retryAtMs = 0;
    if (serverIndex == 1 && _hosts[0][0] != '\0') {
        _fallbackSinceMs = millis();
    } else {
        _fallbackSinceMs = 0;
    }
    xSemaphoreGive(_mutex);

    uint32_t ep = ++_nextEpoch;
    if (ep == 0) ep = ++_nextEpoch;
    _activeEpoch.store(ep, std::memory_order_release);
    _connected.store(true, std::memory_order_release);
    _lastActivityMs = millis();
    return true;
}

bool DotClient::sendQueued(bool waitIfIdle) {
    TickType_t waitTicks = waitIfIdle ? pdMS_TO_TICKS(50) : 0;
    while (xQueueReceive(_txQueue, _sendItem, waitTicks) == pdTRUE) {
        waitTicks = 0;
#ifdef PLANCK_DOT_DROP_EVERY
        // Test builds only: lose every Nth query so the DNS task's plain-DNS retry runs
        static uint32_t dropCounter = 0;
        if (++dropCounter % PLANCK_DOT_DROP_EVERY == 0) {
            _tlsQueries.fetch_add(1, std::memory_order_relaxed);
            continue;
        }
#endif
        _txFrameBuf[0] = static_cast<uint8_t>(_sendItem->len >> 8);
        _txFrameBuf[1] = static_cast<uint8_t>(_sendItem->len & 0xFF);
        memcpy(_txFrameBuf + 2, _sendItem->data, _sendItem->len);
        if (!writeAll(_txFrameBuf, _sendItem->len + 2)) {
            if (_sendItem->len >= 2) {
                uint16_t txId = (static_cast<uint16_t>(_sendItem->data[0]) << 8) | _sendItem->data[1];
                pushDroppedTxId(txId);
            }
            return false;
        }
        _tlsQueries.fetch_add(1, std::memory_order_relaxed);
        _lastActivityMs = millis();
    }
    return true;
}

// A small lookup (the resolver's own name, type A) so an idle connection isn't closed
bool DotClient::sendKeepalive() {
    char host[40];
    xSemaphoreTake(_mutex, portMAX_DELAY);
    memcpy(host, _hosts[_server], sizeof(host));
    xSemaphoreGive(_mutex);

    uint8_t* q = _txFrameBuf;
    size_t n = 2;
    uint16_t id = 0;
    while (id == 0) {
        id = static_cast<uint16_t>(esp_random() & 0xFFFF);
    }
    _keepaliveId = id;
    const uint8_t header[12] = {static_cast<uint8_t>(id >> 8), static_cast<uint8_t>(id & 0xFF),
                                0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
    memcpy(q + n, header, sizeof(header));
    n += sizeof(header);

    const char* name = host;
    while (*name) {
        const char* dot = strchr(name, '.');
        size_t label = dot ? static_cast<size_t>(dot - name) : strlen(name);
        if (label == 0 || label > 63 || n + label + 6 > (2 + MAX_QUERY)) {
            _lastActivityMs = millis();
            return true;
        }
        q[n++] = static_cast<uint8_t>(label);
        memcpy(q + n, name, label);
        n += label;
        name += label + (dot ? 1 : 0);
    }
    q[n++] = 0;
    q[n++] = 0; q[n++] = 1;   // A
    q[n++] = 0; q[n++] = 1;   // IN
    q[0] = static_cast<uint8_t>((n - 2) >> 8);
    q[1] = static_cast<uint8_t>((n - 2) & 0xFF);
    if (!writeAll(q, n)) return false;
    _lastActivityMs = millis();
    return true;
}

// Waits (up to IO_TIMEOUT_MS from `started`) for the socket to become readable or writable
bool DotClient::waitSocket(bool forWrite, uint32_t started) {
    uint32_t elapsed = millis() - started;
    if (elapsed >= IO_TIMEOUT_MS) return false;
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(_fd, &fds);
    uint32_t left = IO_TIMEOUT_MS - elapsed;
    struct timeval tv = {static_cast<time_t>(left / 1000), static_cast<suseconds_t>((left % 1000) * 1000)};
    return select(_fd + 1, forWrite ? nullptr : &fds, forWrite ? &fds : nullptr, nullptr, &tv) > 0;
}

bool DotClient::writeAll(const uint8_t* data, size_t len) {
    size_t sent = 0;
    uint32_t started = millis();
    while (sent < len) {
        ssize_t n = esp_tls_conn_write(_tls, data + sent, len - sent);
        if (n > 0) {
            sent += n;
        } else if (n == ESP_TLS_ERR_SSL_WANT_WRITE || n == ESP_TLS_ERR_SSL_WANT_READ) {
            if (!waitSocket(n == ESP_TLS_ERR_SSL_WANT_WRITE, started)) { _closeReason = "write timed out"; return false; }
        } else {
            _closeReason = "write failed"; _closeCode = n;
            return false;
        }
    }
    return true;
}

bool DotClient::readExact(uint8_t* buf, size_t len) {
    size_t got = 0;
    uint32_t started = millis();
    while (got < len) {
        ssize_t n = esp_tls_conn_read(_tls, buf + got, len - got);
        if (n > 0) {
            got += n;
        } else if (n == 0) {
            _closeReason = "closed by the resolver mid-reply";
            return false;
        } else if (n == ESP_TLS_ERR_SSL_WANT_READ || n == ESP_TLS_ERR_SSL_WANT_WRITE) {
            if (!waitSocket(n == ESP_TLS_ERR_SSL_WANT_WRITE, started)) { _closeReason = "reply timed out"; return false; }
        } else {
            _closeReason = "read failed"; _closeCode = n;
            return false;
        }
    }
    return true;
}

bool DotClient::readReplies(bool& idleClosedLowPower) {
    idleClosedLowPower = false;

    // Wait briefly for something to read: already-decrypted bytes, or the socket
    if (esp_tls_get_bytes_avail(_tls) <= 0) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(_fd, &fds);
        struct timeval tv = {0, 10000};
        int r = select(_fd + 1, &fds, nullptr, nullptr, &tv);
        if (r < 0) { _closeReason = "socket error"; return false; }
        if (r == 0) return true;  // nothing yet
    }

    // Take every complete reply that's ready
    for (int frames = 0; frames < 16; ++frames) {
        uint8_t lenBytes[2];
        ssize_t first = esp_tls_conn_read(_tls, lenBytes, 2);
        if (first == ESP_TLS_ERR_SSL_WANT_READ || first == ESP_TLS_ERR_SSL_WANT_WRITE) {
            return true;  // only TLS housekeeping arrived; no reply yet
        }
        if (first <= 0) {
            _closeReason = (first == 0) ? "closed by the resolver" : "read failed";
            _closeCode = first;
            if (first == 0 && _inFlight.load() <= 0 && BatteryManager::instance().isLowPowerMode()) {
                idleClosedLowPower = true;
            }
            return false;
        }
        if (first == 1 && !readExact(lenBytes + 1, 1)) return false;
        size_t len = (static_cast<size_t>(lenBytes[0]) << 8) | lenBytes[1];
        if (len < sizeof(DnsHeader)) { _closeReason = "bad reply length"; return false; }
        if (!readExact(_frameBuf, len)) return false;

        _lastActivityMs = millis();
        uint16_t rxId = (static_cast<uint16_t>(_frameBuf[0]) << 8) | _frameBuf[1];
        if (_keepaliveId != 0 && rxId == _keepaliveId) {
            _keepaliveId = 0;  // our own keepalive; nothing to relay
            continue;
        }
        if (len > MAX_REPLY) {
            // Exceeds queue item buffer: keep the question and set TC
            len = DnsProtocol::truncateToQuestion(_frameBuf, MAX_REPLY);
            if (len == 0) continue;
        }
        _readReplyItem->len = static_cast<uint16_t>(len);
        memcpy(_readReplyItem->data, _frameBuf, len);
        if (xQueueSend(_rxQueue, _readReplyItem, pdMS_TO_TICKS(20)) != pdTRUE) {
            // Queue full: notify UpstreamManager immediately so it falls back & decrements _inFlight
            pushDroppedTxId(rxId);
        }

        if (esp_tls_get_bytes_avail(_tls) <= 0) {
            fd_set fds;
            FD_ZERO(&fds);
            FD_SET(_fd, &fds);
            struct timeval tv = {0, 0};
            if (select(_fd + 1, &fds, nullptr, nullptr, &tv) <= 0) break;
        }
    }
    return true;
}

void DotClient::taskLoop() {
    bool wasWifiUp = false;
    bool wasPortalBlocked = false;

    for (;;) {
        bool wifiUp = (WiFi.status() == WL_CONNECTED);
        bool portalBlocked = WifiManager::instance().isCaptivePortalDetected() ||
                             BlocklistManager::instance().isPortalLoginActive();
        bool want = _enabled.load() && wifiUp && !portalBlocked;

        // Reset backoff whenever Wi-Fi reconnects or captive portal clears
        if ((wifiUp && !wasWifiUp) || (!portalBlocked && wasPortalBlocked)) {
            xSemaphoreTake(_mutex, portMAX_DELAY);
            _retryAtMs = 0;
            _consecutiveFailures = 0;
            _server = 0;
            _fallbackSinceMs = 0;
            xSemaphoreGive(_mutex);
        }
        wasWifiUp = wifiUp;
        wasPortalBlocked = portalBlocked;

        if (!want) {
            if (_tls) disconnect();
            xSemaphoreTake(_mutex, portMAX_DELAY);
            _plainSince = uptimeSeconds();  // only time spent wanting TLS counts as plain
            if (!wifiUp) {
                _retryAtMs = 0;
                _consecutiveFailures = 0;
                _server = 0;
            }
            xSemaphoreGive(_mutex);
            drainTxQueue();
            vTaskDelay(pdMS_TO_TICKS(200));
            continue;
        }

        if (_resolversChanged.exchange(false)) {
            if (_tls) disconnect();
            drainTxQueue();
        }

        if (!_tls) {
            drainTxQueue();
            xSemaphoreTake(_mutex, portMAX_DELAY);
            bool backingOff = (_retryAtMs != 0 && !millisReached(millis(), _retryAtMs));
            bool has0 = (_hosts[0][0] != '\0');
            bool has1 = (_hosts[1][0] != '\0');
            int server = _server;
            xSemaphoreGive(_mutex);

            if (backingOff) {
                vTaskDelay(pdMS_TO_TICKS(500));
                continue;
            }
            if (!has0 && !has1) {
                vTaskDelay(pdMS_TO_TICKS(1000));  // no resolver with a known TLS name
                continue;
            }

            int first = ((server == 0 && has0) || !has1) ? 0 : 1;
            if (!has0) first = 1;
            bool ok = connect(first);
            if (!ok && !_resolversChanged.load()) {
                int second = 1 - first;
                bool hasSecond = (second == 0) ? has0 : has1;
                if (hasSecond) ok = connect(second);
            }

            if (!ok) {
                _failures.fetch_add(1, std::memory_order_relaxed);
                xSemaphoreTake(_mutex, portMAX_DELAY);
                _consecutiveFailures++;
                uint32_t shift = (_consecutiveFailures > 5) ? 5 : (_consecutiveFailures - 1);
                uint32_t backoff = 30000UL << shift;
                if (backoff > MAX_BACKOFF_MS) backoff = MAX_BACKOFF_MS;
                _retryAtMs = millis() + backoff;
                if (_retryAtMs == 0) _retryAtMs = 1;
                xSemaphoreGive(_mutex);
                Serial.printf("[DoT] Using plain DNS for %u s, then trying TLS again.\n",
                              (unsigned int)(backoff / 1000));
            }
            continue;
        }

        // If running on fallback, probe primary non-destructively while keeping fallback session up
        bool probePrimary = false;
        if (_inFlight.load() <= 0 && uxQueueMessagesWaiting(_txQueue) == 0) {
            xSemaphoreTake(_mutex, portMAX_DELAY);
            if (_server == 1 && _hosts[0][0] != '\0' &&
                (millis() - _fallbackSinceMs >= PRIMARY_PROBE_INTERVAL_MS)) {
                probePrimary = true;
            }
            xSemaphoreGive(_mutex);
        }
        if (probePrimary) {
            int probeFd = -1;
            esp_tls_t* probeTls = openTlsConnection(0, PROBE_CONNECT_TIMEOUT_MS, probeFd);
            if (probeTls) {
                esp_tls_conn_destroy(_tls);
                _tls = probeTls;
                _fd = probeFd;
                xSemaphoreTake(_mutex, portMAX_DELAY);
                _server = 0;
                _fallbackSinceMs = 0;
                _consecutiveFailures = 0;
                _retryAtMs = 0;
                xSemaphoreGive(_mutex);
                _lastActivityMs = millis();
            } else {
                // Keep the working fallback TLS connection alive; back off next probe
                xSemaphoreTake(_mutex, portMAX_DELAY);
                _fallbackSinceMs = millis();
                xSemaphoreGive(_mutex);
            }
            continue;
        }

        bool idleClosedLowPower = false;
        bool waitIfIdle = (_inFlight.load() <= 0);
        bool ok = sendQueued(waitIfIdle) && readReplies(idleClosedLowPower);
        bool lowPower = BatteryManager::instance().isLowPowerMode();
        if (ok && !lowPower && (millis() - _lastActivityMs > KEEPALIVE_IDLE_MS)) {
            ok = sendKeepalive();
        }
        if (!ok) {
            Serial.printf("[DoT] Connection ended (%s, code %d), %u s after the last reply; reconnecting.\n",
                          _closeReason[0] ? _closeReason : "unknown", _closeCode,
                          (unsigned int)((millis() - _lastActivityMs) / 1000));
            _closeReason = "";
            _closeCode = 0;
            disconnect();
            drainTxQueue();

            // In low-power mode, if the server closed an idle connection, avoid churning TLS
            // handshakes every ~10 s by cooling down before reconnecting.
            if (idleClosedLowPower) {
                for (int i = 0; i < 60; ++i) {
                    if (!_enabled.load() || _resolversChanged.load() ||
                        WiFi.status() != WL_CONNECTED || !BatteryManager::instance().isLowPowerMode()) {
                        break;
                    }
                    vTaskDelay(pdMS_TO_TICKS(500));
                }
            }
        }
    }
}
