#include "blocklist_manager.h"
#include "uptime.h"
#include "config.h"
#include "fnv1a.h"
#include "storage_manager.h"
#include "wifi_manager.h"
#include "time_utils.h"
#include "blocklist_parser.h"
#include "domain_match.h"
#include <WiFi.h>
#include <WiFiClient.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <esp_crt_bundle.h>
#include <ssl_client.h>
#include <esp_heap_caps.h>
#include <esp_task_wdt.h>
#include <algorithm>
#include <ctype.h>
#include <strings.h>
#include <time.h>

#ifndef BLOCKLIST_TRANSFER_TIMEOUT_MS
#define BLOCKLIST_TRANSFER_TIMEOUT_MS (90UL * 1000UL)
#endif

// Build buffer limits: the buffer is sized once from free PSRAM (see downloadAndApplyLists)
static const size_t BLOCKLIST_PSRAM_RESERVE = 1024 * 1024;  // left free for the DNS cache, TLS, etc.
// Clamped to 500k so /blocklist.bin (500k * 8 B = 4.0 MB) fits inside the 4.375 MiB LittleFS partition
static const size_t MAX_BLOCKLIST_ENTRIES = 500000;
static const uint32_t SNTP_SYNC_WAIT_MS = 10000UL;
static const uint32_t EPOCH_VALID_MIN = 1700000000UL;

namespace {
int64_t x509TimeToEpoch(const mbedtls_x509_time& t) {
    int64_t y = t.year;
    uint32_t m = static_cast<uint32_t>(t.mon);
    uint32_t d = static_cast<uint32_t>(t.day);
    y -= (m <= 2);
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const uint32_t yoe = static_cast<uint32_t>(y - era * 400);
    const uint32_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const uint32_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const int64_t days = era * 146097 + static_cast<int64_t>(doe) - 719468;
    return days * 86400LL + static_cast<int64_t>(t.hour) * 3600LL +
           static_cast<int64_t>(t.min) * 60LL + static_cast<int64_t>(t.sec);
}

bool isValidX509TimeFields(const mbedtls_x509_time& t) {
    return t.year >= 1970 && t.year <= 2100 &&
           t.mon >= 1 && t.mon <= 12 &&
           t.day >= 1 && t.day <= 31 &&
           t.hour >= 0 && t.hour <= 23 &&
           t.min >= 0 && t.min <= 59 &&
           t.sec >= 0 && t.sec <= 60;
}

class BundleWiFiClientSecure : public WiFiClientSecure {
public:
    void enableCertBundle() {
        attach_ssl_certificate_bundle(sslclient.get(), true);
        _use_ca_bundle = true;
        _use_insecure = false;
    }

    int connect(IPAddress ip, uint16_t port) override {
        return verifyAfterConnect(WiFiClientSecure::connect(ip, port, _CA_cert, _cert, _private_key));
    }
    int connect(IPAddress ip, uint16_t port, int32_t timeout) override {
        _timeout = timeout;
        return verifyAfterConnect(WiFiClientSecure::connect(ip, port, _CA_cert, _cert, _private_key));
    }
    int connect(const char* host, uint16_t port) override {
        return verifyAfterConnect(WiFiClientSecure::connect(host, port, _CA_cert, _cert, _private_key));
    }
    int connect(const char* host, uint16_t port, int32_t timeout) override {
        _timeout = timeout;
        return verifyAfterConnect(WiFiClientSecure::connect(host, port, _CA_cert, _cert, _private_key));
    }

private:
    int verifyAfterConnect(int ok) {
        if (!ok) return 0;
        if (_use_insecure) return 1;

        const mbedtls_x509_crt* crt = getPeerCertificate();
        if (!crt) {
            Serial.println("[Blocklist] TLS peer certificate missing; rejecting.");
            stop();
            return 0;
        }

        // Prebuilt Arduino ESP-IDF libs build mbedTLS without MBEDTLS_HAVE_TIME_DATE,
        // so enforce X.509 valid_from / valid_to explicitly once SNTP has synced.
        time_t rawNow = time(nullptr);
        if (rawNow > static_cast<time_t>(EPOCH_VALID_MIN)) {
            int64_t nowSec = static_cast<int64_t>(rawNow);
            for (const mbedtls_x509_crt* c = crt; c != nullptr; c = c->next) {
                if (!isValidX509TimeFields(c->valid_from) || !isValidX509TimeFields(c->valid_to)) {
                    Serial.println("[Blocklist] TLS peer certificate has invalid validity dates; rejecting.");
                    stop();
                    return 0;
                }
                int64_t fromSec = x509TimeToEpoch(c->valid_from);
                int64_t toSec = x509TimeToEpoch(c->valid_to);
                if (nowSec < fromSec || nowSec > toSec) {
                    Serial.printf("[Blocklist] TLS cert expired or not yet valid (%04d-%02d-%02d..%04d-%02d-%02d); rejecting.\n",
                                  c->valid_from.year, c->valid_from.mon, c->valid_from.day,
                                  c->valid_to.year, c->valid_to.mon, c->valid_to.day);
                    stop();
                    return 0;
                }
            }
        }
        return 1;
    }
};

void sortHashesWithYield(uint64_t* lo, uint64_t* hi) {
    const size_t n = static_cast<size_t>(hi - lo);
    if (n <= 32768) {
        std::sort(lo, hi);
        if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
        vTaskDelay(1);
        return;
    }
    uint64_t* mid = lo + n / 2;
    std::nth_element(lo, mid, hi);
    if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
    vTaskDelay(1);
    sortHashesWithYield(lo, mid);
    sortHashesWithYield(mid + 1, hi);
}

String resolveRedirectUrl(const String& baseUrl, const String& location) {
    if (location.startsWith("https://") || location.startsWith("HTTPS://") ||
        location.startsWith("http://") || location.startsWith("HTTP://")) {
        return location;
    }
    int schemeEnd = baseUrl.indexOf("://");
    if (schemeEnd < 0) return "";
    String scheme = baseUrl.substring(0, schemeEnd);
    int hostStart = schemeEnd + 3;
    int pathStart = baseUrl.indexOf('/', hostStart);
    String origin = (pathStart >= 0) ? baseUrl.substring(0, pathStart) : baseUrl;
    if (location.startsWith("//")) {
        return scheme + ":" + location;
    }
    if (location.startsWith("/")) {
        return origin + location;
    }
    int lastSlash = baseUrl.lastIndexOf('/');
    String dir = (lastSlash > hostStart) ? baseUrl.substring(0, lastSlash + 1) : (origin + "/");
    return dir + location;
}
} // namespace

BlocklistManager& BlocklistManager::instance() {
    static BlocklistManager inst;
    return inst;
}

BlocklistManager::BlocklistManager() {
    _swapMutex = xSemaphoreCreateMutex();
    _listsMutex = xSemaphoreCreateMutex();
    _blockSubdomains.store(DEFAULT_BLOCK_SUBDOMAINS, std::memory_order_relaxed);
}

BlocklistManager::~BlocklistManager() {
    if (_hashes) {
        heap_caps_free(_hashes);
    }
    if (_swapMutex) vSemaphoreDelete(_swapMutex);
    if (_listsMutex) vSemaphoreDelete(_listsMutex);
}

bool BlocklistManager::begin() {
    // 1. Try loading cached blocklist immediately from SD/LittleFS
    Serial.println("[Blocklist] Checking persistent cache...");
    uint64_t* cachedHashes = nullptr;
    size_t cachedCount = 0;
    size_t cachedCap = 0;
    uint32_t cachedTs = 0;

    if (StorageManager::instance().loadBlocklistCache(cachedHashes, cachedCount, cachedCap, cachedTs)) {
        xSemaphoreTake(_swapMutex, portMAX_DELAY);
        _hashes = cachedHashes;
        _count.store(cachedCount, std::memory_order_relaxed);
        _capacity = cachedCap;
        _lastUpdatedTimestamp.store(cachedTs, std::memory_order_relaxed);
        xSemaphoreGive(_swapMutex);
        _lastDownloadSucceeded.store(true, std::memory_order_relaxed);
        _lastCacheSaveSucceeded.store(true, std::memory_order_relaxed);
        _lastDownloadAttemptMs.store(millis(), std::memory_order_relaxed);
        _pendingBootAgeCheck.store(true, std::memory_order_relaxed);
        Serial.printf("[Blocklist] Instant blocking active with %u cached domains!\n", (unsigned int)cachedCount);
    } else {
        _lastCacheSaveSucceeded.store(false, std::memory_order_relaxed);
        Serial.println("[Blocklist] No cached blocklist available. Will download on Wi-Fi connection.");
    }

    // 2. Load user allowlist and blacklist
    String allowText = StorageManager::instance().loadAllowlist();
    if (allowText.length() > 0) {
        updateAllowlist(allowText);
    }

    String blackText = StorageManager::instance().loadBlacklist();
    if (blackText.length() > 0) {
        updateBlacklist(blackText);
    }

    return true;
}

bool BlocklistManager::isDomainBlocked(const char* domain, uint64_t domainHash) {
    if (!domain || domain[0] == '\0') return false;

    const bool blockSubdomains = _blockSubdomains.load(std::memory_order_relaxed);

    // 1. Check Allowlist (Allowlist ALWAYS wins, including subdomains!)
    xSemaphoreTake(_listsMutex, portMAX_DELAY);
    if (!_allowlistHashes.empty() &&
        hashListMatches(_allowlistHashes.data(), _allowlistHashes.size(), domain, domainHash, true)) {
        xSemaphoreGive(_listsMutex);
        return false;
    }

    // 2. Check if blocking is temporarily paused or portal login is active
    if (isPaused() || isPortalLoginActive()) {
        xSemaphoreGive(_listsMutex);
        return false;
    }

    // 3. Check Custom Blacklist (blocking example.com also blocks its subdomains, like the lists)
    if (!_blacklistHashes.empty() &&
        hashListMatches(_blacklistHashes.data(), _blacklistHashes.size(), domain, domainHash, blockSubdomains)) {
        xSemaphoreGive(_listsMutex);
        return true;
    }
    xSemaphoreGive(_listsMutex);

    // 4. Check Downloaded Blocklist
    xSemaphoreTake(_swapMutex, portMAX_DELAY);
    size_t count = _count.load(std::memory_order_relaxed);
    if (!_hashes || count == 0) {
        xSemaphoreGive(_swapMutex);
        return false;
    }

    // Exact match, plus parent domains when subdomain blocking is on
    bool matched = hashListMatches(_hashes, count, domain, domainHash, blockSubdomains);
    xSemaphoreGive(_swapMutex);
    return matched;
}

void BlocklistManager::parseDomainLists(const String& text, std::vector<uint64_t>& outHashes) {
    outHashes.clear();
    const char* raw = text.c_str();
    const size_t len = text.length();
    char lineBuf[320];
    size_t linePos = 0;
    bool lineOverflow = false;

    auto processLine = [&](char* buf) {
        char* domain = nullptr;
        size_t domainLen = extractBlocklistDomain(buf, &domain, true);
        if (domainLen > 0) {
            outHashes.push_back(fnv1a64(domain, domainLen));
        }
    };

    for (size_t i = 0; i < len; ++i) {
        char c = raw[i];
        if (c == '\n') {
            if (!lineOverflow && linePos > 0) {
                lineBuf[linePos] = '\0';
                processLine(lineBuf);
            }
            linePos = 0;
            lineOverflow = false;
        } else if (c != '\r') {
            if (!lineOverflow) {
                if (linePos < sizeof(lineBuf) - 1) {
                    lineBuf[linePos++] = c;
                } else {
                    lineOverflow = true;
                }
            }
        }
    }

    if (!lineOverflow && linePos > 0) {
        lineBuf[linePos] = '\0';
        processLine(lineBuf);
    }

    std::sort(outHashes.begin(), outHashes.end());
    outHashes.erase(std::unique(outHashes.begin(), outHashes.end()), outHashes.end());
}

void BlocklistManager::updateAllowlist(const String& content) {
    std::vector<uint64_t> parsed;
    parseDomainLists(content, parsed);
    xSemaphoreTake(_listsMutex, portMAX_DELAY);
    _allowlistHashes.swap(parsed);
    size_t count = _allowlistHashes.size();
    xSemaphoreGive(_listsMutex);
    Serial.printf("[Blocklist] Allowlist updated with %u rules.\n", (unsigned int)count);
}

void BlocklistManager::updateBlacklist(const String& content) {
    std::vector<uint64_t> parsed;
    parseDomainLists(content, parsed);
    xSemaphoreTake(_listsMutex, portMAX_DELAY);
    _blacklistHashes.swap(parsed);
    size_t count = _blacklistHashes.size();
    xSemaphoreGive(_listsMutex);
    Serial.printf("[Blocklist] Custom blacklist updated with %u rules.\n", (unsigned int)count);
}

void BlocklistManager::pauseBlocking(uint32_t durationSec) {
    durationSec = clampTimerDurationSec(durationSec);
    uint32_t until = millis() + (durationSec * 1000UL);
    portENTER_CRITICAL(&_timerLock);
    _pauseUntilMs = until;
    _pauseActive = true;
    portEXIT_CRITICAL(&_timerLock);
    Serial.printf("[Blocklist] Blocking paused for %u seconds.\n", (unsigned int)durationSec);
}

void BlocklistManager::resumeBlocking() {
    portENTER_CRITICAL(&_timerLock);
    _pauseActive = false;
    portEXIT_CRITICAL(&_timerLock);
    Serial.println("[Blocklist] Blocking resumed.");
}

bool BlocklistManager::isPaused() const {
    portENTER_CRITICAL(&_timerLock);
    bool active = _pauseActive;
    uint32_t until = _pauseUntilMs;
    portEXIT_CRITICAL(&_timerLock);
    return active && !millisReached(millis(), until);
}

uint32_t BlocklistManager::getPauseRemainingSec() const {
    uint32_t now = millis();
    portENTER_CRITICAL(&_timerLock);
    bool active = _pauseActive;
    uint32_t until = _pauseUntilMs;
    portEXIT_CRITICAL(&_timerLock);
    if (!active || millisReached(now, until)) return 0;
    return (until - now) / 1000UL;
}

void BlocklistManager::startPortalLogin(uint32_t durationSec) {
    durationSec = clampTimerDurationSec(durationSec);
    uint32_t until = millis() + (durationSec * 1000UL);
    portENTER_CRITICAL(&_timerLock);
    _portalLoginUntilMs = until;
    _portalLoginActive = true;
    portEXIT_CRITICAL(&_timerLock);
    Serial.printf("[Portal] Portal Login bypass enabled for %u seconds.\n", (unsigned int)durationSec);
}

void BlocklistManager::endPortalLogin() {
    portENTER_CRITICAL(&_timerLock);
    _portalLoginActive = false;
    portEXIT_CRITICAL(&_timerLock);
    Serial.println("[Portal] Portal Login bypass ended. Standard ad-blocking resumed.");
}

bool BlocklistManager::isPortalLoginActive() const {
    portENTER_CRITICAL(&_timerLock);
    bool active = _portalLoginActive;
    uint32_t until = _portalLoginUntilMs;
    portEXIT_CRITICAL(&_timerLock);
    return active && !millisReached(millis(), until);
}

uint32_t BlocklistManager::getPortalLoginRemainingSec() const {
    uint32_t now = millis();
    portENTER_CRITICAL(&_timerLock);
    bool active = _portalLoginActive;
    uint32_t until = _portalLoginUntilMs;
    portEXIT_CRITICAL(&_timerLock);
    if (!active || millisReached(now, until)) return 0;
    return (until - now) / 1000UL;
}

BlocklistManager::FeedFetchStatus BlocklistManager::fetchUrl(const char* url, uint64_t*& list, size_t& count,
                                                             size_t& capacity, bool useConditional,
                                                             String& etag, String& lastModified, String& outError) {
    Serial.printf("[Blocklist] Downloading from: %s\n", url);
    outError = "";

    const uint32_t transferStartMs = millis();
    String currentUrl = url;
    const bool initialHttps = (strncasecmp(url, "https://", 8) == 0);
    static const int MAX_REDIRECTS = 5;

    for (int hop = 0; hop <= MAX_REDIRECTS; ++hop) {
        if (millis() - transferStartMs >= BLOCKLIST_TRANSFER_TIMEOUT_MS) {
            outError = "transfer deadline exceeded";
            Serial.println("[Blocklist] Source transfer deadline exceeded before request.");
            return FeedFetchStatus::FAILED;
        }
        if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();

        const bool isHttps = (strncasecmp(currentUrl.c_str(), "https://", 8) == 0);
        const bool isHttp = (strncasecmp(currentUrl.c_str(), "http://", 7) == 0);
        if (!isHttps && !isHttp) {
            outError = "unsupported URL scheme";
            return FeedFetchStatus::FAILED;
        }
        if (initialHttps && !isHttps) {
            outError = "blocked HTTPS-to-HTTP redirect";
            Serial.println("[Blocklist] Refusing HTTPS-to-HTTP downgrade redirect!");
            return FeedFetchStatus::FAILED;
        }

        BundleWiFiClientSecure tlsClient;
        WiFiClient plainClient;
        NetworkClient* netClient = nullptr;
        if (isHttps) {
            tlsClient.enableCertBundle(); // Verify TLS certificates + expiry against root CA bundle
            tlsClient.setHandshakeTimeout(8);
            tlsClient.setTimeout(15000);
            netClient = &tlsClient;
        } else {
            plainClient.setTimeout(15000);
            netClient = &plainClient;
        }

        HTTPClient http;
        http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
        // HTTP/1.0: no chunked encoding (we read the raw stream), and the body ends at
        // Content-Length or connection close, which the completeness check relies on
        http.useHTTP10(true);
        http.setConnectTimeout(8000);
        http.setTimeout(8000);

        const char* headerKeys[] = { "ETag", "Last-Modified", "Location" };
        http.collectHeaders(headerKeys, 3);

        if (!http.begin(*netClient, currentUrl)) {
            outError = "HTTPClient begin failed";
            Serial.println("[Blocklist] HTTPClient begin failed!");
            return FeedFetchStatus::FAILED;
        }
        http.addHeader("Connection", "close");
        http.addHeader("User-Agent", "ESP32-Planck/1.5");
        if (useConditional && hop == 0) {
            if (etag.length() > 0) http.addHeader("If-None-Match", etag);
            if (lastModified.length() > 0) http.addHeader("If-Modified-Since", lastModified);
        }

        if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
        int httpCode = http.GET();
        if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();

        if (httpCode == HTTP_CODE_MOVED_PERMANENTLY || httpCode == HTTP_CODE_FOUND ||
            httpCode == HTTP_CODE_SEE_OTHER || httpCode == HTTP_CODE_TEMPORARY_REDIRECT ||
            httpCode == HTTP_CODE_PERMANENT_REDIRECT) {
            String loc = http.getLocation();
            if (loc.length() == 0) loc = http.header("Location");
            loc.trim();
            http.end();

            if (loc.length() == 0 || hop == MAX_REDIRECTS) {
                outError = (hop == MAX_REDIRECTS) ? "too many redirects" : "empty redirect location";
                return FeedFetchStatus::FAILED;
            }
            String nextUrl = resolveRedirectUrl(currentUrl, loc);
            if (nextUrl.length() == 0) {
                outError = "invalid redirect location";
                return FeedFetchStatus::FAILED;
            }
            currentUrl = nextUrl;
            continue;
        }

        if (httpCode == HTTP_CODE_NOT_MODIFIED) {
            Serial.println("[Blocklist] Source returned 304 Not Modified.");
            http.end();
            return FeedFetchStatus::NOT_MODIFIED;
        }

        if (httpCode != HTTP_CODE_OK) {
            outError = "HTTP " + String(httpCode);
            Serial.printf("[Blocklist] HTTP GET failed, code: %d\n", httpCode);
            http.end();
            return FeedFetchStatus::FAILED;
        }

        String respEtag = http.header("ETag");
        respEtag.trim();
        String respLastMod = http.header("Last-Modified");
        respLastMod.trim();
        if (respEtag.length() > 160) respEtag = "";
        if (respLastMod.length() > 80) respLastMod = "";

        const int totalSize = http.getSize(); // -1 when the server sends no Content-Length
        if (totalSize == 0) {
            outError = "empty response";
            Serial.println("[Blocklist] Empty blocklist response (Content-Length: 0).");
            http.end();
            return FeedFetchStatus::FAILED;
        }

        NetworkClient* stream = http.getStreamPtr();
        if (!stream) {
            outError = "missing HTTP stream";
            Serial.println("[Blocklist] Failed to get HTTP stream pointer!");
            http.end();
            return FeedFetchStatus::FAILED;
        }

        const size_t startCount = count; // rolled back if this source is incomplete
        char lineBuf[320];
        size_t linePos = 0;
        bool lineOverflow = false;
        size_t linesParsed = 0;
        size_t lastReportedDomains = 0;
        uint32_t lastFeed = millis();
        bool outOfMemory = false;
        bool stalled = false;
        bool timedOut = false;

        // Adds one line's domain to the PSRAM list; false only when memory runs out
        auto addLine = [&](char* line) -> bool {
            char* domain = nullptr;
            size_t domainLen = extractBlocklistDomain(line, &domain, true);
            if (domainLen == 0) return true;

            if (count >= capacity) {
                // The buffer was sized to all the PSRAM we can spare; growing it would risk running out
                Serial.printf("[Blocklist] Lists exceed available memory (%u entries). Abandoning this source.\n",
                              (unsigned int)capacity);
                return false;
            }

            list[count++] = fnv1a64(domain, domainLen);

            if (count - lastReportedDomains >= 20000) {
                Serial.printf("[Blocklist] Streamed %u domains so far...\n", (unsigned int)count);
                lastReportedDomains = count;
            }
            return true;
        };

        const size_t CHUNK_SIZE = 4096;
        uint8_t* chunkBuf = static_cast<uint8_t*>(malloc(CHUNK_SIZE));
        if (!chunkBuf) {
            outError = "out of heap";
            Serial.println("[Blocklist] Failed to allocate chunk buffer!");
            http.end();
            return FeedFetchStatus::FAILED;
        }

        int remaining = totalSize;
        size_t totalBytesRead = 0;
        uint32_t lastDataTime = millis();

        while (!outOfMemory && (remaining > 0 || remaining == -1) && (http.connected() || stream->available() > 0)) {
            uint32_t now = millis();
            if (now - transferStartMs >= BLOCKLIST_TRANSFER_TIMEOUT_MS) {
                timedOut = true;
                break;
            }
            if (now - lastFeed > 2000) {
                if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
                lastFeed = now;
            }

            int avail = stream->available();
            if (avail <= 0) {
                if (!http.connected()) break;
                if (now - lastDataTime > 15000) {
                    // Connection open but silent: treat as a stalled, incomplete download
                    stalled = true;
                    break;
                }
                delay(2);
                continue;
            }

            size_t toRead = (avail > static_cast<int>(CHUNK_SIZE)) ? CHUNK_SIZE : avail;
            int nRead = stream->read(chunkBuf, toRead);
            if (nRead <= 0) {
                delay(1);
                continue;
            }

            lastDataTime = millis();
            totalBytesRead += static_cast<size_t>(nRead);

            if (remaining > 0) {
                remaining -= nRead;
                if (remaining < 0) remaining = 0;
            }

            for (int i = 0; i < nRead; ++i) {
                char c = static_cast<char>(chunkBuf[i]);

                if (c == '\n') {
                    if (!lineOverflow) {
                        lineBuf[linePos] = '\0';
                        linesParsed++;
                        if (!addLine(lineBuf)) {
                            outOfMemory = true;
                            break;
                        }
                    }
                    linePos = 0;
                    lineOverflow = false;
                } else if (c != '\r') {
                    if (!lineOverflow) {
                        if (linePos < sizeof(lineBuf) - 1) {
                            lineBuf[linePos++] = c;
                        } else {
                            // Discard remainder of overlong line instead of splitting into fake entries
                            lineOverflow = true;
                        }
                    }
                }
            }
        }

        free(chunkBuf);
        http.end();

        // Complete = non-empty body and either every byte of Content-Length arrived or
        // (when Content-Length was absent) connection closed normally without stall/timeout/OOM
        bool complete = !outOfMemory && !stalled && !timedOut && totalBytesRead > 0 &&
                        (totalSize > 0 ? remaining == 0 : totalSize < 0);
        if (complete && !lineOverflow && linePos > 0) {
            // Last line had no trailing newline
            lineBuf[linePos] = '\0';
            linesParsed++;
            complete = addLine(lineBuf);
        }

        if (!complete) {
            const char* reason = outOfMemory ? "out of PSRAM"
                               : timedOut  ? "90s deadline exceeded"
                               : stalled   ? "stalled"
                                           : "connection closed early";
            outError = reason;
            Serial.printf("[Blocklist] Incomplete download (%s): discarding %u domains from this source.\n",
                          reason, (unsigned int)(count - startCount));
            count = startCount;
            return FeedFetchStatus::FAILED;
        }

        etag = respEtag;
        lastModified = respLastMod;
        Serial.printf("[Blocklist] Finished reading: %u lines parsed, %u domains extracted.\n",
                      (unsigned int)linesParsed, (unsigned int)(count - startCount));
        return FeedFetchStatus::OK;
    }

    outError = "redirect error";
    return FeedFetchStatus::FAILED;
}

bool BlocklistManager::requestRefresh() {
    bool expected = false;
    if (!_isUpdating.compare_exchange_strong(expected, true)) return false;
    _lastDownloadAttemptMs.store(millis(), std::memory_order_relaxed);

    // TLS + HTTP need a roomy stack; Core 0 keeps the download off Core 1 (DNS / web / serial)
    BaseType_t res = xTaskCreatePinnedToCore(refreshTaskEntry, "BlocklistRefresh", 12288, this, 1, nullptr, 0);
    if (res != pdPASS) {
        Serial.println("[Blocklist] Failed to start refresh task!");
        _lastDownloadSucceeded.store(false, std::memory_order_relaxed);
        _isUpdating.store(false, std::memory_order_release);
        return false;
    }
    return true;
}

void BlocklistManager::refreshTaskEntry(void* param) {
    BlocklistManager* self = static_cast<BlocklistManager*>(param);
    esp_task_wdt_add(NULL);
    self->downloadAndApplyLists();
    esp_task_wdt_delete(NULL);
    vTaskDelete(NULL);
}

bool BlocklistManager::downloadAndApplyLists() {
    _isUpdating.store(true, std::memory_order_relaxed);

    Serial.println("\n[Blocklist] === Starting blocklist download & rebuild ===");
    if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();

    std::vector<BlocklistFeed> feeds;
    StorageManager::instance().loadFeeds(feeds);

    size_t enabledCount = 0;
    for (const auto& f : feeds) {
        if (f.enabled && f.url.length() > 0) enabledCount++;
    }

    if (enabledCount == 0) {
        Serial.println("[Blocklist] All feeds disabled; clearing active downloaded blocklist.");
        uint64_t* oldList = nullptr;
        if (xSemaphoreTake(_swapMutex, portMAX_DELAY) == pdTRUE) {
            oldList = _hashes;
            _hashes = nullptr;
            _count.store(0, std::memory_order_relaxed);
            _capacity = 0;
            xSemaphoreGive(_swapMutex);
        }
        if (oldList) heap_caps_free(oldList);
        StorageManager::instance().clearBlocklistCache();
        for (auto& f : feeds) {
            f.last_count = 0;
            f.last_error = "";
        }
        StorageManager::instance().updateFeedResults(feeds);
        _lastDownloadSucceeded.store(true, std::memory_order_relaxed);
        _lastCacheSaveSucceeded.store(true, std::memory_order_relaxed);
        _isUpdating.store(false, std::memory_order_release);
        return true;
    }

    // Size the build buffer once from free PSRAM. Growing it with realloc while the old list is
    // still active could need old list + new buffer + a temporary copy at the same time.
    size_t largestFree = heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM);
    size_t newCapacity = largestFree > BLOCKLIST_PSRAM_RESERVE
                             ? (largestFree - BLOCKLIST_PSRAM_RESERVE) / sizeof(uint64_t) : 0;
    if (newCapacity > MAX_BLOCKLIST_ENTRIES) newCapacity = MAX_BLOCKLIST_ENTRIES;
    Serial.printf("[Blocklist] Build buffer: %u entries (%u KB of PSRAM)\n",
                  (unsigned int)newCapacity, (unsigned int)(newCapacity * sizeof(uint64_t) / 1024));
    uint64_t* newList = newCapacity >= 10000
        ? static_cast<uint64_t*>(heap_caps_malloc(newCapacity * sizeof(uint64_t), MALLOC_CAP_SPIRAM))
        : nullptr;
    if (!newList) {
        Serial.println("[Blocklist] Failed to allocate initial PSRAM buffer for download!");
        _lastDownloadSucceeded.store(false, std::memory_order_relaxed);
        _isUpdating.store(false, std::memory_order_release);
        return false;
    }

    const bool haveActiveList = _count.load(std::memory_order_relaxed) > 0;
    size_t newCount = 0;
    size_t succeededSources = 0;
    size_t failedSources = 0;
    bool anyFeedModified = false;
    std::vector<size_t> notModifiedIndices;

    auto fetchFeed = [&](size_t idx, bool allowConditional) -> FeedFetchStatus {
        BlocklistFeed& feed = feeds[idx];
        String mirrors = feed.url;
        String lastErr;
        int start = 0;

        while (start < static_cast<int>(mirrors.length())) {
            int sep = mirrors.indexOf('|', start);
            if (sep == -1) sep = mirrors.length();
            String url = mirrors.substring(start, sep);
            url.trim();
            start = sep + 1;
            if (url.length() == 0) continue;

            bool useCond = allowConditional && haveActiveList && feed.last_count > 0 &&
                           feed.etag_url.equals(url) &&
                           (feed.etag.length() > 0 || feed.last_modified.length() > 0);
            String etag = useCond ? feed.etag : "";
            String lastMod = useCond ? feed.last_modified : "";
            size_t beforeCount = newCount;

            FeedFetchStatus st = fetchUrl(url.c_str(), newList, newCount, newCapacity,
                                          useCond, etag, lastMod, lastErr);
            if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();

            if (st == FeedFetchStatus::NOT_MODIFIED) {
                feed.last_error = "";
                return FeedFetchStatus::NOT_MODIFIED;
            }
            if (st == FeedFetchStatus::OK) {
                feed.last_count = static_cast<uint32_t>(newCount - beforeCount);
                feed.last_error = "";
                feed.etag = etag;
                feed.last_modified = lastMod;
                feed.etag_url = url;
                return FeedFetchStatus::OK;
            }
        }
        feed.last_error = lastErr.length() > 0 ? lastErr : "download failed";
        return FeedFetchStatus::FAILED;
    };

    for (size_t i = 0; i < feeds.size(); ++i) {
        if (!feeds[i].enabled || feeds[i].url.length() == 0) {
            feeds[i].last_count = 0;
            feeds[i].last_error = "";
            continue;
        }
        FeedFetchStatus st = fetchFeed(i, true);
        if (st == FeedFetchStatus::NOT_MODIFIED) {
            notModifiedIndices.push_back(i);
            succeededSources++;
        } else if (st == FeedFetchStatus::OK) {
            anyFeedModified = true;
            succeededSources++;
        } else {
            failedSources++;
        }
    }

    time_t rawNow = time(nullptr);
    uint32_t nowEpoch = (rawNow > static_cast<time_t>(EPOCH_VALID_MIN)) ? static_cast<uint32_t>(rawNow) : 0;

    // Fast path: every enabled feed returned 304 Not Modified and an active list is already loaded
    if (!anyFeedModified && failedSources == 0 && !notModifiedIndices.empty() && haveActiveList) {
        Serial.println("[Blocklist] All feeds returned 304 Not Modified; keeping active list without flash rewrite.");
        heap_caps_free(newList);
        if (nowEpoch > 0) {
            _lastUpdatedTimestamp.store(nowEpoch, std::memory_order_relaxed);
            for (size_t idx : notModifiedIndices) {
                feeds[idx].last_updated = nowEpoch;
            }
        }
        StorageManager::instance().updateFeedResults(feeds);
        _lastDownloadSucceeded.store(true, std::memory_order_relaxed);
        _lastCacheSaveSucceeded.store(StorageManager::instance().hasBlocklistCache(), std::memory_order_relaxed);
        _isUpdating.store(false, std::memory_order_release);
        return true;
    }

    // If some feeds changed (200) and others returned 304, re-fetch the 304 feeds unconditionally
    // so their domains remain included in the rebuilt PSRAM array.
    if (anyFeedModified && !notModifiedIndices.empty()) {
        for (size_t idx : notModifiedIndices) {
            FeedFetchStatus st = fetchFeed(idx, false);
            if (st != FeedFetchStatus::OK) {
                succeededSources--;
                failedSources++;
            }
        }
    }

    // Tolerate single-feed errors when other feeds succeed; abort only if ALL feeds failed or empty
    if (succeededSources == 0 || newCount == 0) {
        Serial.printf("[Blocklist] %u of %u enabled sources failed (0 domains built). Retaining existing active list.\n",
                      (unsigned int)failedSources, (unsigned int)enabledCount);
        heap_caps_free(newList);
        StorageManager::instance().updateFeedResults(feeds);
        _lastDownloadSucceeded.store(false, std::memory_order_relaxed);
        _isUpdating.store(false, std::memory_order_release);
        return false;
    }

    if (failedSources > 0) {
        Serial.printf("[Blocklist] Warning: %u of %u enabled feeds failed; applying domains from %u working feeds.\n",
                      (unsigned int)failedSources, (unsigned int)enabledCount, (unsigned int)succeededSources);
    }

    Serial.printf("[Blocklist] Sorting %u hashes in PSRAM...\n", (unsigned int)newCount);
    sortHashesWithYield(newList, newList + newCount);

    Serial.println("[Blocklist] Deduplicating hashes...");
    uint64_t* endPtr = std::unique(newList, newList + newCount);
    newCount = static_cast<size_t>(endPtr - newList);
    if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
    vTaskDelay(1);
    Serial.printf("[Blocklist] Final unique blocklist count: %u domains.\n", (unsigned int)newCount);

    // Give the unused part of the build buffer back (shrinking happens in place)
    uint64_t* shrunk = static_cast<uint64_t*>(heap_caps_realloc(newList, newCount * sizeof(uint64_t), MALLOC_CAP_SPIRAM));
    if (shrunk) {
        newList = shrunk;
        newCapacity = newCount;
    }

    // Atomic swap
    uint64_t* oldList = nullptr;
    rawNow = time(nullptr);
    nowEpoch = (rawNow > static_cast<time_t>(EPOCH_VALID_MIN)) ? static_cast<uint32_t>(rawNow) : 0;

    if (xSemaphoreTake(_swapMutex, portMAX_DELAY) == pdTRUE) {
        oldList = _hashes;
        _hashes = newList;
        _count.store(newCount, std::memory_order_relaxed);
        _capacity = newCapacity;
        _lastUpdatedTimestamp.store(nowEpoch, std::memory_order_relaxed);
        xSemaphoreGive(_swapMutex);
    }

    if (oldList) {
        heap_caps_free(oldList);
    }

    for (auto& f : feeds) {
        if (f.enabled && f.last_error.length() == 0 && nowEpoch > 0) {
            f.last_updated = nowEpoch;
        }
    }
    StorageManager::instance().updateFeedResults(feeds);

    // Save to persistent storage cache (SD or LittleFS) and record status
    bool cacheSaved = StorageManager::instance().saveBlocklistCache(newList, newCount, nowEpoch);
    _lastCacheSaveSucceeded.store(cacheSaved, std::memory_order_relaxed);
    if (!cacheSaved) {
        Serial.println("[Blocklist] WARNING: Failed to save blocklist cache to flash/SD!");
    }

    _lastDownloadSucceeded.store(true, std::memory_order_relaxed);
    _isUpdating.store(false, std::memory_order_release);
    Serial.println("[Blocklist] === Blocklist rebuild & swap complete! ===\n");
    return true;
}

void BlocklistManager::loopWorker() {
    uint32_t now = millis();
    if (_isUpdating.load(std::memory_order_acquire)) return;

    if (WiFi.status() != WL_CONNECTED) {
        _wifiConnectedSinceMs = 0;
        return;
    }
    if (_wifiConnectedSinceMs == 0) {
        _wifiConnectedSinceMs = now;
    }

    if (WifiManager::instance().isCaptivePortalDetected() || isPortalLoginActive()) {
        return;
    }

    // Allow SNTP a brief window to lock after Wi-Fi connects so TLS peer cert validity
    // dates can be enforced and cache/feed timestamps record wall-clock epoch.
    time_t rawNow = time(nullptr);
    bool timeSynced = rawNow > static_cast<time_t>(EPOCH_VALID_MIN);
    if (!timeSynced && (now - _wifiConnectedSinceMs < SNTP_SYNC_WAIT_MS)) {
        return;
    }

    size_t count = _count.load(std::memory_order_relaxed);
    uint32_t lastAttempt = _lastDownloadAttemptMs.load(std::memory_order_relaxed);
    bool lastSucceeded = _lastDownloadSucceeded.load(std::memory_order_relaxed);

    bool needRefresh = false;
    if (timeSynced && _pendingBootAgeCheck.exchange(false, std::memory_order_relaxed)) {
        uint32_t cachedTs = _lastUpdatedTimestamp.load(std::memory_order_relaxed);
        uint32_t nowEpoch = static_cast<uint32_t>(rawNow);
        if (cachedTs == 0 || (nowEpoch >= cachedTs && (nowEpoch - cachedTs) >= 86400UL)) {
            Serial.println("[Blocklist] Cached list is >=24h old (or undated); scheduling refresh.");
            needRefresh = true;
        }
    }

    if (!needRefresh) {
        if (count == 0 && lastAttempt == 0) {
            needRefresh = true;
        } else if (!lastSucceeded) {
            uint32_t retryMs = (count == 0) ? 60000UL : BLOCKLIST_RETRY_INTERVAL_MS;
            if (now - lastAttempt >= retryMs) {
                needRefresh = true;
            }
        } else if (now - lastAttempt >= BLOCKLIST_REFRESH_INTERVAL_MS) {
            needRefresh = true;
        }
    }

    if (needRefresh) {
        requestRefresh();
    }
}
