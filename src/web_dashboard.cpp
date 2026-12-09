#include "web_dashboard.h"
#include "uptime.h"
#include "time_utils.h"
#include "config.h"
#include "stats_manager.h"
#include "blocklist_manager.h"
#include "dns_server.h"
#include "dns_cache.h"
#include "upstream_manager.h"
#include "storage_manager.h"
#include "wifi_manager.h"
#include "battery_manager.h"
#include <ArduinoJson.h>
#include <Update.h>
#include <esp_core_dump.h>
#include <esp_heap_caps.h>
#include <esp_ota_ops.h>
#include <esp_random.h>
#include <esp_task_wdt.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <mbedtls/md.h>
#include <algorithm>
#include <ctype.h>
#include <string.h>
#include "fnv1a.h"
#include "dot_client.h"
#include "validation_utils.h"
#include "version.h"

// Generated from web/index.html at build time by scripts/embed_dashboard.py (gzipped)
#include "dashboard_html.h"

// The admin password every image ships with, printed in the README. While it's unchanged,
// anyone who can reach the dashboard already has admin rights, so first-run setup may
// replace it without credentials. A different password compiled into config.h never qualifies.
static const char* PUBLIC_DEFAULT_ADMIN_PASSWORD = "admin123";
static const size_t MIN_ADMIN_PASSWORD_LEN = 8;
static const size_t MAX_JSON_ACTION_BYTES = 2048;
static const size_t MAX_JSON_LISTS_BYTES = 32768;
static const size_t MAX_JSON_BACKUP_BYTES = 98304;
static const size_t MAX_CUSTOM_DNS_LIMIT = 128;
static const size_t MAX_DEVICE_NAMES_LIMIT = 64;
static const size_t MIN_OTA_FIRMWARE_BYTES = 65536;
static const size_t MAX_OTA_FIRMWARE_BYTES = 0x1C0000; // Matches 1.75 MiB app0/app1 slot

// ArduinoJson allocator backed by PSRAM so large responses (/api/lists, /api/devices,
// /api/queries, /api/backup) never spike internal SRAM.
class SpiRamAllocator : public ArduinoJson::Allocator {
public:
    void* allocate(size_t size) override {
        void* p = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        return p ? p : malloc(size);
    }

    void deallocate(void* ptr) override {
        heap_caps_free(ptr);
    }

    void* reallocate(void* ptr, size_t new_size) override {
        void* p = heap_caps_realloc(ptr, new_size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        return p ? p : realloc(ptr, new_size);
    }

    static ArduinoJson::Allocator* instance() {
        static SpiRamAllocator alloc;
        return &alloc;
    }
};

// Streams serialized JSON directly to the socket in 1 KB chunks without building an intermediate String.
class BufferedClientPrint : public Print {
public:
    explicit BufferedClientPrint(NetworkClient& client) : _client(client) {}

    size_t write(uint8_t b) override {
        if (_failed) return 0;
        _buf[_pos++] = b;
        if (_pos == sizeof(_buf) && !flushBuf()) return 0;
        return 1;
    }

    size_t write(const uint8_t* buffer, size_t size) override {
        if (_failed || !buffer || size == 0) return 0;
        size_t written = 0;
        while (written < size) {
            size_t space = sizeof(_buf) - _pos;
            size_t chunk = std::min(space, size - written);
            memcpy(_buf + _pos, buffer + written, chunk);
            _pos += chunk;
            written += chunk;
            if (_pos == sizeof(_buf) && !flushBuf()) return written;
        }
        return written;
    }

    bool flushBuf() {
        if (_pos == 0) return !_failed;
        if (!_client.connected()) {
            _failed = true;
            _pos = 0;
            return false;
        }
        size_t sent = 0;
        while (sent < _pos) {
            size_t n = _client.write(_buf + sent, _pos - sent);
            if (n == 0) {
                _failed = true;
                _pos = 0;
                return false;
            }
            sent += n;
        }
        _pos = 0;
        if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
        return true;
    }

private:
    NetworkClient& _client;
    uint8_t _buf[1024];
    size_t _pos = 0;
    bool _failed = false;
};

static void addApiSecurityHeaders(WebServer& server) {
    server.sendHeader("X-Content-Type-Options", "nosniff");
    server.sendHeader("Cache-Control", "no-store");
}

static void sendJsonDoc(WebServer& server, int code, const JsonDocument& doc) {
    addApiSecurityHeaders(server);
    size_t totalLen = measureJson(doc);
    server.setContentLength(totalLen);
    server.send(code, "application/json", "");
    server.setContentLength(CONTENT_LENGTH_NOT_SET);
    if (totalLen > 0) {
        BufferedClientPrint printer(server.client());
        serializeJson(doc, printer);
        printer.flushBuf();
    }
}

static bool isSetupRequired(const SystemSettings& settings) {
    return settings.admin_password == PUBLIC_DEFAULT_ADMIN_PASSWORD;
}

// Why a new admin password is unacceptable, or nullptr if it's fine
static const char* adminPasswordProblem(const String& pass) {
    return adminPasswordProblemStr(pass.c_str(), MIN_ADMIN_PASSWORD_LEN, PUBLIC_DEFAULT_ADMIN_PASSWORD);
}

static void sendJsonError(WebServer& server, int code, const char* msg) {
    JsonDocument doc;
    doc["error"] = msg ? msg : "Error";
    sendJsonDoc(server, code, doc);
}

static bool isJsonContentType(const String& ct) {
    return isJsonContentTypeStr(ct.c_str());
}

static bool requireJsonBody(WebServer& server, size_t maxBytes, JsonDocument& doc) {
    if (!isJsonContentType(server.header("Content-Type"))) {
        sendJsonError(server, 415, "Content-Type must be application/json");
        return false;
    }
    int contentLen = server.clientContentLength();
    if (contentLen < 0 || static_cast<size_t>(contentLen) > maxBytes) {
        sendJsonError(server, 413, "Request body too large");
        return false;
    }
    if (!server.hasArg("plain")) {
        sendJsonError(server, 400, "Missing body");
        return false;
    }
    String body = server.arg("plain");
    if (body.length() > maxBytes) {
        sendJsonError(server, 413, "Request body too large");
        return false;
    }
    if (deserializeJson(doc, body)) {
        sendJsonError(server, 400, "Invalid JSON");
        return false;
    }
    return true;
}

static void normalizeDomainInput(String& domain) {
    domain.trim();
    domain.toLowerCase();
    if (domain.endsWith(".")) {
        domain.remove(domain.length() - 1);
    }
}

// Matches StorageManager::isValidCustomDnsDomain so invalid names fail with HTTP 400 rather than 500.
static bool isValidDomainInput(const String& domain) {
    return isValidDomainNameStr(domain.c_str());
}

static bool isValidNonZeroIpv4(const String& s, IPAddress& out) {
    if (!isValidNonZeroIpv4Str(s.c_str())) return false;
    return out.fromString(s) && static_cast<uint32_t>(out) != 0;
}

static bool isValidDeviceIp(const String& s, String& outCanonical) {
    if (s.length() == 0 || s.indexOf('%') >= 0) return false;
    IPAddress parsed;
    if (isValidNonZeroIpv4(s, parsed)) {
        outCanonical = parsed.toString();
        return true;
    }
    if (parsed.fromString(s) && parsed.type() == IPv6) {
        uint8_t raw[16];
        for (int i = 0; i < 16; ++i) raw[i] = parsed[i];
        if (!isIpv6UnspecifiedBytes(raw)) {
            outCanonical = parsed.toString(false);
            return true;
        }
    }
    return false;
}

static bool isValidSubnetMask(const String& s) {
    return isValidSubnetMaskStr(s.c_str());
}

static bool constantTimeBytesEqual(const uint8_t* a, const uint8_t* b, size_t len) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= (a[i] ^ b[i]);
    }
    return diff == 0;
}

// Hashes both strings with SHA-256 first so comparison timing never leaks password length.
static bool constantTimeStringEqual(const String& a, const String& b) {
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return false;
    uint8_t digestA[32];
    uint8_t digestB[32];
    if (mbedtls_md(md, reinterpret_cast<const unsigned char*>(a.c_str()), a.length(), digestA) != 0) return false;
    if (mbedtls_md(md, reinterpret_cast<const unsigned char*>(b.c_str()), b.length(), digestB) != 0) return false;
    return constantTimeBytesEqual(digestA, digestB, sizeof(digestA));
}

static bool isLockoutActive(uint32_t now, uint32_t lockedUntilMs) {
    if (lockedUntilMs == 0) return false;
    uint32_t rem = lockedUntilMs - now;
    return rem != 0 && rem <= 3600000UL;
}

static const char* resetReasonToString(esp_reset_reason_t reason) {
    switch (reason) {
        case ESP_RST_POWERON:    return "poweron";
        case ESP_RST_EXT:        return "ext";
        case ESP_RST_SW:         return "sw";
        case ESP_RST_PANIC:      return "panic";
        case ESP_RST_INT_WDT:    return "int_wdt";
        case ESP_RST_TASK_WDT:   return "task_wdt";
        case ESP_RST_WDT:        return "wdt";
        case ESP_RST_DEEPSLEEP:  return "deepsleep";
        case ESP_RST_BROWNOUT:   return "brownout";
        case ESP_RST_SDIO:       return "sdio";
        case ESP_RST_USB:        return "usb";
        case ESP_RST_JTAG:       return "jtag";
        case ESP_RST_EFUSE:      return "efuse";
        case ESP_RST_PWR_GLITCH: return "pwr_glitch";
        case ESP_RST_CPU_LOCKUP: return "cpu_lockup";
        default:                 return "unknown";
    }
}

static void formatQtype(uint16_t qtype, char* out, size_t cap) {
    if (qtype == 1) strncpy(out, "A", cap);
    else if (qtype == 28) strncpy(out, "AAAA", cap);
    else if (qtype == 12) strncpy(out, "PTR", cap);
    else if (qtype == 5) strncpy(out, "CNAME", cap);
    else if (qtype == 15) strncpy(out, "MX", cap);
    else if (qtype == 16) strncpy(out, "TXT", cap);
    else if (qtype == 64) strncpy(out, "SVCB", cap);
    else if (qtype == 65) strncpy(out, "HTTPS", cap);
    else snprintf(out, cap, "%u", qtype);
    out[cap - 1] = '\0';
}

static bool extractHostFromAuthority(const String& authority, String& outHost) {
    char hostBuf[260];
    if (!extractHostFromAuthorityStr(authority.c_str(), hostBuf, sizeof(hostBuf))) return false;
    outHost = hostBuf;
    return true;
}

static bool isAllowedHomeHostname(const String& host) {
    String mdnsHost = String(MDNS_HOSTNAME);
    mdnsHost.toLowerCase();
    if (host == mdnsHost || host == (mdnsHost + ".local")) return true;
    if (host == "localhost" || host == "127.0.0.1" || host == "[::1]") return true;

    IPAddress localIp = WifiManager::instance().getLocalIP();
    if (static_cast<uint32_t>(localIp) != 0 && host == localIp.toString()) return true;
    IPAddress staIp = WifiManager::instance().getStaIP();
    if (static_cast<uint32_t>(staIp) != 0 && host == staIp.toString()) return true;

    String ll6 = WifiManager::instance().getLinkLocalIPv6();
    if (ll6.length() > 0 && host == ("[" + ll6 + "]")) return true;
    String g6 = WifiManager::instance().getGlobalIPv6();
    if (g6.length() > 0 && host == ("[" + g6 + "]")) return true;
    return false;
}

// Cached top-domain aggregates in /api/stats (avoid re-sorting 2,000 PSRAM log entries on idle polls)
static std::vector<TopDomainItem> g_cachedTopBlocked;
static std::vector<TopDomainItem> g_cachedTopQueried;
static uint32_t g_cachedTopQueriesGen = 0;
static bool g_topCacheValid = false;

namespace {

struct OtaUploadState {
    bool started = false;
    bool rejected = false;
    bool updateBegun = false;
    bool succeeded = false;
    int statusCode = 400;
    uint32_t retryAfterSec = 0;
    String errorMsg;
    size_t totalWritten = 0;

    void reset() {
        started = false;
        rejected = false;
        updateBegun = false;
        succeeded = false;
        statusCode = 400;
        retryAfterSec = 0;
        errorMsg = "";
        totalWritten = 0;
    }
};

struct RestoreUploadState {
    bool rejected = false;
    bool overflow = false;
    bool aborted = false;
    int statusCode = 400;
    uint32_t retryAfterSec = 0;
    String errorMsg;
    uint8_t* buf = nullptr;
    size_t len = 0;
    size_t cap = 0;

    void freeBuf() {
        if (buf) {
            heap_caps_free(buf);
            buf = nullptr;
        }
        len = 0;
        cap = 0;
    }

    void reset() {
        freeBuf();
        rejected = false;
        overflow = false;
        aborted = false;
        statusCode = 400;
        retryAfterSec = 0;
        errorMsg = "";
    }
};

} // namespace

static OtaUploadState g_otaState;
static RestoreUploadState g_restoreState;

// Upload request handlers call back into WebDashboard::checkHostAndAuthSilent / scheduleReboot.

namespace {

class OtaRequestHandler : public RequestHandler {
public:
    bool canHandle(HTTPMethod method, const String& uri) override {
        return method == HTTP_POST && uri == "/api/ota";
    }
    bool canUpload(const String& uri) override {
        return uri == "/api/ota";
    }
    bool canRaw(const String& uri) override {
        return uri == "/api/ota";
    }
    bool canHandle(WebServer& server, HTTPMethod method, const String& uri) override {
        (void)server;
        return canHandle(method, uri);
    }
    bool canUpload(WebServer& server, const String& uri) override {
        (void)server;
        return canUpload(uri);
    }
    bool canRaw(WebServer& server, const String& uri) override {
        (void)server;
        return canRaw(uri);
    }

    void upload(WebServer& server, const String& uri, HTTPUpload& up) override {
        (void)uri;
        if (up.status == UPLOAD_FILE_START) {
            beginUpload(server);
        } else if (up.status == UPLOAD_FILE_WRITE) {
            writeChunk(up.buf, up.currentSize);
        } else if (up.status == UPLOAD_FILE_END) {
            endUpload();
        } else if (up.status == UPLOAD_FILE_ABORTED) {
            abortUpload();
        }
    }

    void raw(WebServer& server, const String& uri, HTTPRaw& r) override {
        (void)uri;
        if (r.status == RAW_START) {
            beginUpload(server);
        } else if (r.status == RAW_WRITE) {
            writeChunk(r.buf, r.currentSize);
        } else if (r.status == RAW_END) {
            endUpload();
        } else if (r.status == RAW_ABORTED) {
            abortUpload();
        }
    }

    bool handle(WebServer& server, HTTPMethod method, const String& uri) override;

private:
    void beginUpload(WebServer& server) {
        g_otaState.reset();
        g_otaState.started = true;

        int authStatus = 401;
        const char* authMsg = "Unauthorized";
        uint32_t retryAfter = 0;
        if (!WebDashboard::instance().checkHostAndAuthSilent(authStatus, authMsg, retryAfter)) {
            g_otaState.rejected = true;
            g_otaState.statusCode = authStatus;
            g_otaState.errorMsg = authMsg;
            g_otaState.retryAfterSec = retryAfter;
            return;
        }

        int contentLen = server.clientContentLength();
        if (contentLen > static_cast<int>(MAX_OTA_FIRMWARE_BYTES + 4096)) {
            g_otaState.rejected = true;
            g_otaState.statusCode = 413;
            g_otaState.errorMsg = "Firmware image exceeds 1.75 MiB OTA partition.";
            return;
        }

        if (Update.isRunning()) {
            Update.abort();
        }
        if (!Update.begin(UPDATE_SIZE_UNKNOWN, U_FLASH)) {
            g_otaState.rejected = true;
            g_otaState.statusCode = 500;
            g_otaState.errorMsg = String("OTA start failed: ") + Update.errorString();
            return;
        }

        String expectedMd5 = server.header("X-Firmware-MD5");
        expectedMd5.trim();
        if (expectedMd5.length() > 0 && !Update.setMD5(expectedMd5.c_str())) {
            Update.abort();
            g_otaState.rejected = true;
            g_otaState.statusCode = 400;
            g_otaState.errorMsg = "Invalid X-Firmware-MD5 header.";
            return;
        }

        g_otaState.updateBegun = true;
    }

    void writeChunk(uint8_t* data, size_t len) {
        if (g_otaState.rejected || !g_otaState.updateBegun || len == 0) return;
        if (g_otaState.totalWritten + len > MAX_OTA_FIRMWARE_BYTES) {
            Update.abort();
            g_otaState.updateBegun = false;
            g_otaState.rejected = true;
            g_otaState.statusCode = 413;
            g_otaState.errorMsg = "Firmware image exceeds 1.75 MiB OTA partition.";
            return;
        }
        if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
        size_t written = Update.write(data, len);
        if (written != len) {
            g_otaState.rejected = true;
            g_otaState.statusCode = 400;
            g_otaState.errorMsg = String("OTA write failed: ") + Update.errorString();
            Update.abort();
            g_otaState.updateBegun = false;
            return;
        }
        g_otaState.totalWritten += written;
    }

    void endUpload() {
        if (g_otaState.rejected || !g_otaState.updateBegun) return;
        if (g_otaState.totalWritten < MIN_OTA_FIRMWARE_BYTES) {
            Update.abort();
            g_otaState.updateBegun = false;
            g_otaState.rejected = true;
            g_otaState.statusCode = 400;
            g_otaState.errorMsg = "Firmware file is too small or empty.";
            return;
        }
        if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
        if (!Update.end(true)) {
            g_otaState.rejected = true;
            g_otaState.statusCode = 400;
            g_otaState.errorMsg = String("OTA verification failed: ") + Update.errorString();
            g_otaState.updateBegun = false;
            return;
        }
        g_otaState.updateBegun = false;
        g_otaState.succeeded = true;
    }

    void abortUpload() {
        if (g_otaState.updateBegun) {
            Update.abort();
            g_otaState.updateBegun = false;
        }
        if (!g_otaState.rejected) {
            g_otaState.rejected = true;
            g_otaState.statusCode = 400;
            g_otaState.errorMsg = "Firmware upload aborted.";
        }
    }
};

class RestoreRequestHandler : public RequestHandler {
public:
    bool canHandle(HTTPMethod method, const String& uri) override {
        return method == HTTP_POST && uri == "/api/restore";
    }
    bool canRaw(const String& uri) override {
        return uri == "/api/restore";
    }
    bool canHandle(WebServer& server, HTTPMethod method, const String& uri) override {
        (void)server;
        return canHandle(method, uri);
    }
    bool canRaw(WebServer& server, const String& uri) override {
        (void)server;
        return canRaw(uri);
    }

    void raw(WebServer& server, const String& uri, HTTPRaw& r) override {
        (void)uri;
        if (r.status == RAW_START) {
            g_restoreState.reset();
            int authStatus = 401;
            const char* authMsg = "Unauthorized";
            uint32_t retryAfter = 0;
            if (!WebDashboard::instance().checkHostAndAuthSilent(authStatus, authMsg, retryAfter)) {
                g_restoreState.rejected = true;
                g_restoreState.statusCode = authStatus;
                g_restoreState.errorMsg = authMsg;
                g_restoreState.retryAfterSec = retryAfter;
                return;
            }
            if (!isJsonContentType(server.header("Content-Type"))) {
                g_restoreState.rejected = true;
                g_restoreState.statusCode = 415;
                g_restoreState.errorMsg = "Content-Type must be application/json";
                return;
            }
            int contentLen = server.clientContentLength();
            if (contentLen <= 0) {
                g_restoreState.rejected = true;
                g_restoreState.statusCode = 400;
                g_restoreState.errorMsg = "Missing or invalid Content-Length";
                return;
            }
            if (static_cast<size_t>(contentLen) > MAX_JSON_BACKUP_BYTES) {
                g_restoreState.rejected = true;
                g_restoreState.overflow = true;
                g_restoreState.statusCode = 413;
                g_restoreState.errorMsg = "Backup payload exceeds 96 KB limit.";
                return;
            }
            size_t allocBytes = static_cast<size_t>(contentLen) + 1;
            g_restoreState.buf = static_cast<uint8_t*>(heap_caps_malloc(allocBytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
            if (!g_restoreState.buf) {
                g_restoreState.buf = static_cast<uint8_t*>(malloc(allocBytes));
            }
            if (!g_restoreState.buf) {
                g_restoreState.rejected = true;
                g_restoreState.statusCode = 500;
                g_restoreState.errorMsg = "Out of memory for restore payload.";
                return;
            }
            g_restoreState.cap = allocBytes;
            g_restoreState.len = 0;
        } else if (r.status == RAW_WRITE) {
            if (g_restoreState.rejected || !g_restoreState.buf) return;
            if (g_restoreState.len + r.currentSize >= g_restoreState.cap) {
                g_restoreState.freeBuf();
                g_restoreState.rejected = true;
                g_restoreState.overflow = true;
                g_restoreState.statusCode = 413;
                g_restoreState.errorMsg = "Backup payload exceeds limit.";
                return;
            }
            memcpy(g_restoreState.buf + g_restoreState.len, r.buf, r.currentSize);
            g_restoreState.len += r.currentSize;
        } else if (r.status == RAW_END) {
            if (g_restoreState.buf && g_restoreState.len < g_restoreState.cap) {
                g_restoreState.buf[g_restoreState.len] = '\0';
            }
        } else if (r.status == RAW_ABORTED) {
            g_restoreState.freeBuf();
            g_restoreState.aborted = true;
        }
    }

    bool handle(WebServer& server, HTTPMethod method, const String& uri) override;
};

} // namespace

WebDashboard& WebDashboard::instance() {
    static WebDashboard inst;
    return inst;
}

WebDashboard::WebDashboard() : _server(WEB_SERVER_PORT) {}

bool WebDashboard::begin(uint16_t port) {
    // Cache boot-time crash/reset telemetry once (esp_core_dump_image_check reads flash)
    _resetReason = esp_reset_reason();
    _coredumpPresent = (esp_core_dump_image_check() == ESP_OK);

    // WebServer only keeps request headers it was asked to collect
    // (collectHeaders replaces the list, so every header needed goes in this one call)
    static const char* collectedHeaders[] = {
        "X-Admin-Password",
        "X-Session-Token",
        "Accept-Encoding",
        "Content-Type",
        "Host",
        "Origin",
        "X-Firmware-MD5"
    };
    _server.collectHeaders(collectedHeaders, sizeof(collectedHeaders) / sizeof(collectedHeaders[0]));

    _server.on("/", HTTP_GET, [this]() { handleRoot(); });
    _server.on("/", HTTP_HEAD, [this]() { handleRoot(); });
    _server.on("/api/auth/login", HTTP_POST, [this]() { handleApiAuthLogin(); });
    _server.on("/api/auth/logout", HTTP_POST, [this]() { handleApiAuthLogout(); });
    _server.on("/api/stats", HTTP_GET, [this]() { handleApiStats(); });
    _server.on("/api/lists", HTTP_GET, [this]() { handleApiLists(); });
    _server.on("/api/lists", HTTP_POST, [this]() { handleApiLists(); });
    _server.on("/api/action", HTTP_POST, [this]() { handleApiAction(); });
    _server.on("/api/wifi/scan", HTTP_GET, [this]() { handleApiWifiScan(); });
    _server.on("/api/queries", HTTP_GET, [this]() { handleApiQueries(); });
    _server.on("/api/custom_dns", HTTP_GET, [this]() { handleApiCustomDns(); });
    _server.on("/api/custom_dns", HTTP_POST, [this]() { handleApiCustomDns(); });
    _server.on("/api/devices", HTTP_GET, [this]() { handleApiDevices(); });
    _server.on("/api/setup", HTTP_POST, [this]() { handleApiSetup(); });
    _server.on("/api/backup", HTTP_GET, [this]() { handleApiBackup(); });
    _server.addHandler(new OtaRequestHandler());
    _server.addHandler(new RestoreRequestHandler());

    // Captive portal probes redirect to /
    _server.on("/generate_204", HTTP_GET, [this]() { handleCaptivePortal(); });
    _server.on("/hotspot-detect.html", HTTP_GET, [this]() { handleCaptivePortal(); });
    _server.on("/canonical.html", HTTP_GET, [this]() { handleCaptivePortal(); });
    _server.on("/ncsi.txt", HTTP_GET, [this]() { handleCaptivePortal(); });
    _server.on("/connecttest.txt", HTTP_GET, [this]() { handleCaptivePortal(); });

    _server.onNotFound([this]() { handleNotFound(); });

    _server.begin(port);
    Serial.printf("[Web] Web dashboard listening on port %u (reset=%s, coredump=%s)\n",
                  port, resetReasonToString(_resetReason), _coredumpPresent ? "yes" : "no");
    return true;
}

void WebDashboard::scheduleReboot(uint32_t delayMs) {
    _pendingRebootAtMs = millis() + delayMs;
    _pendingReboot = true;
}

void WebDashboard::loopWorker() {
    _server.handleClient();
    if (_pendingReboot && millisReached(millis(), _pendingRebootAtMs)) {
        _pendingReboot = false;
        StatsManager::instance().saveIfDirty(true);
        ESP.restart();
    }
}

bool WebDashboard::isAllowedHost() const {
    // Applies in Travel mode too: the captive-portal redirect is handled by handleNotFound, and the
    // dashboard it lands on uses the AP IP. Skipping this check there would let any website a hotspot
    // client visits rebind its name to the AP IP and read the API.
    String host;
    if (!extractHostFromAuthority(_server.header("Host"), host)) {
        return false;
    }
    if (!isAllowedHomeHostname(host)) {
        return false;
    }

    String originHeader = _server.header("Origin");
    originHeader.trim();
    if (originHeader.length() > 0) {
        if (originHeader == "null") return false;
        String originAuthority = originHeader;
        if (originAuthority.startsWith("http://")) originAuthority.remove(0, 7);
        else if (originAuthority.startsWith("https://")) originAuthority.remove(0, 8);
        else return false;

        int slash = originAuthority.indexOf('/');
        if (slash >= 0) originAuthority = originAuthority.substring(0, slash);
        String originHost;
        if (!extractHostFromAuthority(originAuthority, originHost) || !isAllowedHomeHostname(originHost)) {
            return false;
        }
    }
    return true;
}

bool WebDashboard::verifySessionToken(const String& token) {
    if (token.length() != 48) return false;
    uint32_t now = millis();
    int matchedIdx = -1;
    const uint8_t* cand = reinterpret_cast<const uint8_t*>(token.c_str());

    for (int i = 0; i < MAX_SESSIONS; ++i) {
        AuthSession& s = _sessions[i];
        bool expired = s.active && (static_cast<uint32_t>(now - s.lastUsedMs) >= SESSION_IDLE_TTL_MS);
        if (expired) {
            memset(&s, 0, sizeof(s));
        }
        bool eq = constantTimeBytesEqual(cand, reinterpret_cast<const uint8_t*>(s.token), 48);
        if (s.active && eq) {
            matchedIdx = i;
        }
    }
    if (matchedIdx >= 0) {
        _sessions[matchedIdx].lastUsedMs = now;
        return true;
    }
    return false;
}

bool WebDashboard::createSession(char* outToken, size_t outCap) {
    if (!outToken || outCap < 49) return false;
    uint32_t now = millis();
    int slotIdx = -1;
    int lruIdx = 0;

    for (int i = 0; i < MAX_SESSIONS; ++i) {
        AuthSession& s = _sessions[i];
        if (s.active && static_cast<uint32_t>(now - s.lastUsedMs) >= SESSION_IDLE_TTL_MS) {
            memset(&s, 0, sizeof(s));
        }
        if (!s.active && slotIdx < 0) {
            slotIdx = i;
        }
        if (static_cast<int32_t>(s.lastUsedMs - _sessions[lruIdx].lastUsedMs) < 0) {
            lruIdx = i;
        }
    }
    if (slotIdx < 0) slotIdx = lruIdx;

    uint8_t rnd[24];
    esp_fill_random(rnd, sizeof(rnd));
    AuthSession& target = _sessions[slotIdx];
    memset(&target, 0, sizeof(target));
    static const char HEX_DIGITS[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(rnd); ++i) {
        target.token[i * 2] = HEX_DIGITS[(rnd[i] >> 4) & 0x0F];
        target.token[i * 2 + 1] = HEX_DIGITS[rnd[i] & 0x0F];
    }
    target.token[48] = '\0';
    target.active = true;
    target.lastUsedMs = now;
    memcpy(outToken, target.token, 49);
    return true;
}

void WebDashboard::invalidateAllSessions() {
    memset(_sessions, 0, sizeof(_sessions));
}

bool WebDashboard::verifyPassword(const String& candidate, const SystemSettings& settings,
                                  int& outStatus, const char*& outError, uint32_t& outRetryAfterSec) {
    uint32_t now = millis();
    uint32_t clientIp = static_cast<uint32_t>(_server.client().remoteIP());
    outRetryAfterSec = 0;

    if (isLockoutActive(now, _globalAuthLockedUntilMs)) {
        uint32_t remMs = _globalAuthLockedUntilMs - now;
        outRetryAfterSec = std::max<uint32_t>(1, (remMs + 999UL) / 1000UL);
        outStatus = 429;
        outError = "Too many failed attempts. Try again shortly.";
        return false;
    }

    AuthThrottle* entry = nullptr;
    for (auto& t : _authThrottle) {
        if (t.ip == clientIp) {
            entry = &t;
            break;
        }
    }
    if (entry && isLockoutActive(now, entry->lockedUntilMs)) {
        uint32_t remMs = entry->lockedUntilMs - now;
        outRetryAfterSec = std::max<uint32_t>(1, (remMs + 999UL) / 1000UL);
        outStatus = 429;
        outError = "Too many failed attempts. Try again shortly.";
        return false;
    }

    if (constantTimeStringEqual(candidate, settings.admin_password)) {
        if (entry) *entry = AuthThrottle{};
        _globalAuthFailures = 0;
        _globalAuthLockedUntilMs = 0;
        _globalAuthLastFailureMs = 0;
        return true;
    }

    // Per-IP throttling: prefer unused -> expired -> soonest-expiring active lockout
    if (!entry) {
        AuthThrottle* freeSlot = nullptr;
        AuthThrottle* expiredSlot = nullptr;
        AuthThrottle* soonestSlot = &_authThrottle[0];

        for (auto& t : _authThrottle) {
            if (t.ip == 0) {
                freeSlot = &t;
                break;
            }
            if (!isLockoutActive(now, t.lockedUntilMs)) {
                if (!expiredSlot || static_cast<int32_t>(t.lastFailureMs - expiredSlot->lastFailureMs) < 0) {
                    expiredSlot = &t;
                }
            } else if (static_cast<int32_t>(t.lockedUntilMs - soonestSlot->lockedUntilMs) < 0) {
                soonestSlot = &t;
            }
        }
        entry = freeSlot ? freeSlot : (expiredSlot ? expiredSlot : soonestSlot);
        *entry = AuthThrottle{};
        entry->ip = clientIp;
    }
    if (entry->failures < 255) entry->failures++;
    entry->lastFailureMs = now;
    entry->lockedUntilMs = now + ((entry->failures >= 5) ? 60000UL : 1000UL);

    // Global aggregate backoff resists multi-IP password sprays that would churn the 8-slot table
    if (_globalAuthLastFailureMs != 0 && static_cast<uint32_t>(now - _globalAuthLastFailureMs) > 300000UL) {
        _globalAuthFailures = 0;
    }
    if (_globalAuthFailures < 65535) _globalAuthFailures++;
    _globalAuthLastFailureMs = now;
    if (_globalAuthFailures >= 20) {
        _globalAuthLockedUntilMs = now + 60000UL;
    } else if (_globalAuthFailures >= 15) {
        _globalAuthLockedUntilMs = now + 30000UL;
    } else if (_globalAuthFailures >= 10) {
        _globalAuthLockedUntilMs = now + 10000UL;
    }

    outStatus = 401;
    outError = "Unauthorized: Incorrect admin password";
    return false;
}

bool WebDashboard::checkOptionalAuth(const SystemSettings& settings, bool& outBadAuth,
                                     int& outStatus, const char*& outError, uint32_t& outRetryAfterSec) {
    outBadAuth = false;
    outStatus = 401;
    outError = "Admin authentication required";
    outRetryAfterSec = 0;

    String token = _server.header("X-Session-Token");
    if (token.length() > 0) {
        if (verifySessionToken(token)) return true;
        outBadAuth = true;
        outStatus = 401;
        outError = "Session expired or invalid. Please unlock again.";
        return false;
    }

    String pwd = _server.header("X-Admin-Password");
    if (pwd.length() > 0) {
        if (verifyPassword(pwd, settings, outStatus, outError, outRetryAfterSec)) return true;
        outBadAuth = true;
        return false;
    }

    return false;
}

/**
 * Verifies X-Session-Token or X-Admin-Password against the stored credentials.
 * Custom headers cannot be sent cross-origin without CORS preflight, preserving CSRF defense.
 * Sends the 401/429 response itself and returns false on failure.
 */
bool WebDashboard::checkAuth(const SystemSettings& settings) {
    bool badAuth = false;
    int status = 401;
    const char* errMsg = "Admin authentication required";
    uint32_t retryAfterSec = 0;

    if (checkOptionalAuth(settings, badAuth, status, errMsg, retryAfterSec)) {
        return true;
    }
    if (status == 429 && retryAfterSec > 0) {
        _server.sendHeader("Retry-After", String(retryAfterSec));
    }
    sendJsonError(_server, status, errMsg);
    return false;
}

bool WebDashboard::checkHostAndAuthSilent(int& outStatus, const char*& outMsg, uint32_t& outRetryAfter) {
    // Called inside upload()/raw() before _parseRequest finishes: validate Host + credentials without sending a reply yet.
    if (!isAllowedHost()) {
        outStatus = 403;
        outMsg = "Forbidden: invalid Host header";
        outRetryAfter = 0;
        return false;
    }
    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);
    bool badAuth = false;
    return checkOptionalAuth(settings, badAuth, outStatus, outMsg, outRetryAfter);
}

void WebDashboard::handleRoot() {
    _server.sendHeader("X-Content-Type-Options", "nosniff");
    _server.sendHeader("Referrer-Policy", "no-referrer");
    _server.sendHeader("X-Frame-Options", "DENY");
    _server.sendHeader("Vary", "Accept-Encoding");
    const bool isHead = (_server.method() == HTTP_HEAD);
    // The page is only stored gzipped; every browser accepts that. Tell anything else what to do.
    if (_server.header("Accept-Encoding").indexOf("gzip") < 0) {
        static const char* PLAIN_NOTE =
            "Planck's dashboard is sent gzip-compressed. Open this address in a web browser, "
            "or use: curl --compressed\n";
        if (isHead) {
            _server.setContentLength(strlen(PLAIN_NOTE));
            _server.send(200, "text/plain; charset=utf-8", "");
            _server.setContentLength(CONTENT_LENGTH_NOT_SET);
        } else {
            _server.send(200, "text/plain; charset=utf-8", PLAIN_NOTE);
        }
        return;
    }
    _server.sendHeader("Content-Encoding", "gzip");
    _server.sendHeader("Cache-Control", "no-cache");
    if (isHead) {
        _server.setContentLength(DASHBOARD_HTML_GZ_LEN);
        _server.send(200, "text/html; charset=utf-8", "");
        _server.setContentLength(CONTENT_LENGTH_NOT_SET);
        return;
    }
    _server.send_P(200, "text/html; charset=utf-8", reinterpret_cast<const char*>(DASHBOARD_HTML_GZ), DASHBOARD_HTML_GZ_LEN);
}

void WebDashboard::handleApiAuthLogin() {
    if (!isAllowedHost()) {
        sendJsonError(_server, 403, "Forbidden: invalid Host header");
        return;
    }
    JsonDocument doc;
    if (!requireJsonBody(_server, MAX_JSON_ACTION_BYTES, doc)) return;

    String pwd = doc["password"].isNull() ? "" : doc["password"].as<String>();
    if (pwd.length() == 0) {
        sendJsonError(_server, 400, "Password is required.");
        return;
    }

    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);

    int status = 401;
    const char* errMsg = "Unauthorized: Incorrect admin password";
    uint32_t retryAfter = 0;
    if (!verifyPassword(pwd, settings, status, errMsg, retryAfter)) {
        if (status == 429 && retryAfter > 0) {
            _server.sendHeader("Retry-After", String(retryAfter));
        }
        sendJsonError(_server, status, errMsg);
        return;
    }

    char token[49];
    if (!createSession(token, sizeof(token))) {
        sendJsonError(_server, 500, "Failed to create session.");
        return;
    }

    _server.sendHeader("X-Session-Token", token);
    JsonDocument res;
    res["success"] = true;
    res["token"] = token;
    res["ttl_sec"] = static_cast<uint32_t>(SESSION_IDLE_TTL_MS / 1000UL);
    sendJsonDoc(_server, 200, res);
}

void WebDashboard::handleApiAuthLogout() {
    if (!isAllowedHost()) {
        sendJsonError(_server, 403, "Forbidden: invalid Host header");
        return;
    }
    String token = _server.header("X-Session-Token");
    if (token.length() == 0 && !isJsonContentType(_server.header("Content-Type"))) {
        sendJsonError(_server, 400, "Session token or JSON Content-Type required.");
        return;
    }
    if (token.length() == 48) {
        const uint8_t* cand = reinterpret_cast<const uint8_t*>(token.c_str());
        for (int i = 0; i < MAX_SESSIONS; ++i) {
            if (_sessions[i].active && constantTimeBytesEqual(cand, reinterpret_cast<const uint8_t*>(_sessions[i].token), 48)) {
                memset(&_sessions[i], 0, sizeof(_sessions[i]));
            }
        }
    }
    JsonDocument res;
    res["success"] = true;
    res["message"] = "Logged out.";
    sendJsonDoc(_server, 200, res);
}

void WebDashboard::handleCaptivePortal() {
    // Absolute: the probe arrives under another site's name (captive.apple.com and friends), and the
    // dashboard's API only answers on Planck's own address (see isAllowedHost)
    _server.sendHeader("Location", "http://" + WifiManager::instance().getLocalIP().toString() + "/", true);
    _server.send(302, "text/plain", "");
}

void WebDashboard::handleApiStats() {
    if (!isAllowedHost()) {
        sendJsonError(_server, 403, "Forbidden: invalid Host header");
        return;
    }

    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);

    bool badAuth = false;
    int authStatus = 401;
    const char* authErr = nullptr;
    uint32_t retryAfter = 0;
    bool isAuth = checkOptionalAuth(settings, badAuth, authStatus, authErr, retryAfter);
    // Reject explicit wrong X-Admin-Password attempts with 401/429 so /api/stats cannot be used for unthrottled guessing
    if (badAuth && _server.header("X-Admin-Password").length() > 0) {
        if (authStatus == 429 && retryAfter > 0) _server.sendHeader("Retry-After", String(retryAfter));
        sendJsonError(_server, authStatus, authErr);
        return;
    }

    JsonDocument doc(SpiRamAllocator::instance());

    doc["version"] = PLANCK_VERSION;
    doc["setup_required"] = isSetupRequired(settings);
    doc["authenticated"] = isAuth;
    doc["operating_mode"] = WifiManager::instance().isTravelMode() ? "travel" : "home";
    doc["upstream_connected"] = WifiManager::instance().isConnected();
    doc["hostname"] = MDNS_HOSTNAME;
    doc["your_ip"] = _server.client().remoteIP().toString(); // lets the page mark "this device"
    doc["ap_clients"] = WifiManager::instance().getConnectedStationsCount();
    doc["travel_ap_ssid"] = WifiManager::instance().getTravelApSSID();
    doc["upstream_ssid"] = WifiManager::instance().getUpstreamSSID();
    doc["upstream_rssi"] = WifiManager::instance().getRSSI();
    doc["upstream_ip"] = WifiManager::instance().getStaIP().toString();
    doc["ipv6_local"] = WifiManager::instance().getLinkLocalIPv6();
    doc["ipv6_global"] = WifiManager::instance().getGlobalIPv6();

    // Hotel Captive Portal Detection & Login Bypass
    doc["captive_portal_detected"] = WifiManager::instance().isCaptivePortalDetected();
    {
        DotClient::Status dot = DotClient::instance().status();
        JsonObject enc = doc["encrypted_dns"].to<JsonObject>();
        enc["enabled"] = dot.enabled;
        enc["available"] = dot.available;   // the resolvers have a known TLS name
        enc["connected"] = dot.connected;
        enc["active"] = DotClient::instance().usable();
        enc["server"] = dot.server;
        enc["tls_queries"] = dot.tlsQueries;
        enc["plain_fallbacks"] = dot.fallbacks;
        enc["connect_failures"] = dot.failures;
        enc["paused"] = dot.paused;           // stepped aside for the blocklist download
        enc["plain_for_sec"] = dot.plainForSec;
    }
    doc["portal_login_active"] = BlocklistManager::instance().isPortalLoginActive();
    doc["portal_remaining_sec"] = BlocklistManager::instance().getPortalLoginRemainingSec();

    // Battery & Power
    doc["battery_voltage"] = BatteryManager::instance().getVoltage();
    doc["battery_percent"] = BatteryManager::instance().getPercentage();
    doc["is_battery"] = BatteryManager::instance().isBatteryConnected();
    doc["low_power_mode"] = BatteryManager::instance().isLowPowerMode();

    // Summary metrics & health telemetry
    uint32_t totalNow = StatsManager::instance().getTotalQueries();
    doc["uptime_sec"] = uptimeSeconds();
    doc["total_queries"] = totalNow;
    doc["blocked_queries"] = StatsManager::instance().getBlockedQueries();
    doc["blocked_percent"] = StatsManager::instance().getBlockedPercentage();
    doc["forwarded_queries"] = StatsManager::instance().getForwardedQueries();
    doc["cache_hits"] = StatsManager::instance().getCacheHits();
    doc["cache_hit_percent"] = StatsManager::instance().getCacheHitPercentage();
    doc["local_dns_queries"] = StatsManager::instance().getLocalDnsQueries();
    doc["blocklist_count"] = BlocklistManager::instance().getBlocklistCount();
    doc["blocklist_last_updated"] = BlocklistManager::instance().getLastUpdatedTime();
    doc["blocklist_download_ok"] = BlocklistManager::instance().getLastDownloadSucceeded();
    doc["blocklist_cache_save_ok"] = BlocklistManager::instance().getLastCacheSaveSucceeded();
    doc["is_updating"] = BlocklistManager::instance().isUpdating();
    doc["blocking_paused"] = BlocklistManager::instance().isPaused();
    doc["pause_remaining_sec"] = BlocklistManager::instance().getPauseRemainingSec();
    doc["cache_entries"] = DnsCache::instance().count();
    doc["cache_capacity"] = DNS_CACHE_SIZE;
    doc["cache_evictions"] = DnsCache::instance().evictions();
    doc["free_heap"] = heap_caps_get_free_size(MALLOC_CAP_INTERNAL); // internal SRAM only
    doc["min_free_heap"] = heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL);
    doc["free_psram"] = heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
    doc["total_psram"] = ESP.getPsramSize();
    doc["reset_reason"] = resetReasonToString(_resetReason);
    doc["coredump_present"] = _coredumpPresent;
    doc["loop_stack_hwm"] = static_cast<uint32_t>(uxTaskGetStackHighWaterMark(nullptr)) * sizeof(StackType_t);

    std::vector<UpstreamNetwork> savedList;
    StorageManager::instance().loadTravelNetworks(savedList);
    doc["saved_networks_count"] = savedList.size();

    // Sensitive browsing domains & saved travel SSIDs require admin authentication
    if (isAuth) {
        if (!g_topCacheValid || totalNow != g_cachedTopQueriesGen) {
            if (totalNow == 0) {
                g_cachedTopBlocked.clear();
                g_cachedTopQueried.clear();
            } else {
                StatsManager::instance().getTopBlocked(g_cachedTopBlocked, 10);
                StatsManager::instance().getTopQueried(g_cachedTopQueried, 10);
            }
            g_cachedTopQueriesGen = totalNow;
            g_topCacheValid = true;
        }

        JsonArray arrBlocked = doc["top_blocked"].to<JsonArray>();
        for (const auto& item : g_cachedTopBlocked) {
            JsonObject obj = arrBlocked.add<JsonObject>();
            obj["domain"] = item.domain;
            obj["count"] = item.count;
        }

        JsonArray arrQueried = doc["top_queried"].to<JsonArray>();
        for (const auto& item : g_cachedTopQueried) {
            JsonObject obj = arrQueried.add<JsonObject>();
            obj["domain"] = item.domain;
            obj["count"] = item.count;
        }

        JsonArray arrSaved = doc["saved_networks"].to<JsonArray>();
        for (const auto& net : savedList) {
            JsonObject obj = arrSaved.add<JsonObject>();
            obj["ssid"] = net.ssid;
            obj["last_connected"] = net.last_connected;
        }
    }

    sendJsonDoc(_server, 200, doc);
}

void WebDashboard::handleApiWifiScan() {
    if (!isAllowedHost()) {
        sendJsonError(_server, 403, "Forbidden: invalid Host header");
        return;
    }
    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);
    if (!isSetupRequired(settings) && !checkAuth(settings)) return;

    std::vector<ScannedNetwork> scanned = WifiManager::instance().scanAvailableNetworks();
    JsonDocument doc(SpiRamAllocator::instance());
    JsonArray arr = doc.to<JsonArray>();

    for (const auto& net : scanned) {
        JsonObject obj = arr.add<JsonObject>();
        obj["ssid"] = net.ssid;
        obj["rssi"] = net.rssi;
        obj["is_open"] = net.is_open;
        obj["channel"] = net.channel;
    }

    sendJsonDoc(_server, 200, doc);
}

void WebDashboard::handleApiLists() {
    if (!isAllowedHost()) {
        sendJsonError(_server, 403, "Forbidden: invalid Host header");
        return;
    }
    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);
    if (!checkAuth(settings)) return;

    if (_server.method() == HTTP_GET) {
        JsonDocument doc(SpiRamAllocator::instance());
        doc["allowlist"] = StorageManager::instance().loadAllowlist();
        doc["blacklist"] = StorageManager::instance().loadBlacklist();
        doc["block_subdomains"] = settings.block_subdomains;
        doc["led_blink"] = settings.led_blink;
        doc["upstream_primary"] = settings.upstream_primary;
        doc["upstream_fallback"] = settings.upstream_fallback;
        doc["encrypted_dns"] = settings.encrypted_dns;
        doc["travel_ap_ssid"] = settings.travel_ap_ssid;
        doc["travel_ap_password_set"] = settings.travel_ap_password.length() > 0;
        doc["home_ssid"] = settings.home_ssid;
        doc["home_password_set"] = settings.home_password.length() > 0;
        doc["home_static_ip"] = settings.home_static_ip;
        doc["home_gateway"] = settings.home_gateway;
        doc["home_subnet"] = settings.home_subnet;

        sendJsonDoc(_server, 200, doc);
        return;
    }

    // HTTP POST
    JsonDocument doc(SpiRamAllocator::instance());
    if (!requireJsonBody(_server, MAX_JSON_LISTS_BYTES, doc)) return;

    String type = doc["type"].isNull() ? "" : doc["type"].as<String>();
    if (type == "allowlist") {
        String content = doc["content"].isNull() ? "" : doc["content"].as<String>();
        if (!StorageManager::instance().saveAllowlist(content)) {
            sendJsonError(_server, 500, "Failed to save allowlist.");
            return;
        }
        BlocklistManager::instance().updateAllowlist(content);
        addApiSecurityHeaders(_server);
        _server.send(200, "application/json", "{\"success\":true,\"message\":\"Allowlist updated successfully!\"}");
    } else if (type == "blacklist") {
        String content = doc["content"].isNull() ? "" : doc["content"].as<String>();
        if (!StorageManager::instance().saveBlacklist(content)) {
            sendJsonError(_server, 500, "Failed to save custom blacklist.");
            return;
        }
        BlocklistManager::instance().updateBlacklist(content);
        addApiSecurityHeaders(_server);
        _server.send(200, "application/json", "{\"success\":true,\"message\":\"Custom blacklist updated successfully!\"}");
    } else if (type == "settings") {
        // Validate before applying anything, so a half-filled form can't break DNS or the hotspot
        IPAddress parsedIp;
        const char* fieldError = nullptr;
        if (!doc["upstream_primary"].isNull() && !isValidNonZeroIpv4(doc["upstream_primary"].as<String>(), parsedIp)) {
            fieldError = "Primary upstream DNS must be a valid non-zero IPv4 address.";
        } else if (!doc["upstream_fallback"].isNull() && !isValidNonZeroIpv4(doc["upstream_fallback"].as<String>(), parsedIp)) {
            fieldError = "Fallback upstream DNS must be a valid non-zero IPv4 address.";
        } else if (!doc["travel_ap_ssid"].isNull() &&
                   (doc["travel_ap_ssid"].as<String>().length() == 0 || doc["travel_ap_ssid"].as<String>().length() > 32)) {
            fieldError = "Hotspot name must be 1-32 characters.";
        } else if (!doc["new_password"].isNull() && doc["new_password"].as<String>().length() > 0 &&
                   adminPasswordProblem(doc["new_password"].as<String>())) {
            fieldError = adminPasswordProblem(doc["new_password"].as<String>());
        } else if (!doc["travel_ap_password"].isNull() &&
                   (doc["travel_ap_password"].as<String>().length() < 8 || doc["travel_ap_password"].as<String>().length() > 63)) {
            fieldError = "Hotspot password must be 8-63 characters.";
        }
        if (fieldError) {
            sendJsonError(_server, 400, fieldError);
            return;
        }

        if (!doc["block_subdomains"].isNull()) settings.block_subdomains = doc["block_subdomains"].as<bool>();
        if (!doc["led_blink"].isNull()) settings.led_blink = doc["led_blink"].as<bool>();
        if (!doc["encrypted_dns"].isNull()) settings.encrypted_dns = doc["encrypted_dns"].as<bool>();
        if (!doc["upstream_primary"].isNull()) settings.upstream_primary = doc["upstream_primary"].as<String>();
        if (!doc["upstream_fallback"].isNull()) settings.upstream_fallback = doc["upstream_fallback"].as<String>();
        if (!doc["travel_ap_ssid"].isNull()) settings.travel_ap_ssid = doc["travel_ap_ssid"].as<String>();
        if (!doc["travel_ap_password"].isNull()) settings.travel_ap_password = doc["travel_ap_password"].as<String>();

        bool passwordChanged = false;
        if (!doc["new_password"].isNull() && doc["new_password"].as<String>().length() > 0) {
            String newPass = doc["new_password"].as<String>();
            if (newPass != settings.admin_password) {
                passwordChanged = true;
            }
            settings.admin_password = newPass;
        }

        if (!StorageManager::instance().saveSettings(settings)) {
            sendJsonError(_server, 500, "Failed to save settings.");
            return;
        }
        if (passwordChanged) {
            invalidateAllSessions();
        }

        BlocklistManager::instance().setBlockSubdomains(settings.block_subdomains);
        DnsServer::instance().setLedBlink(settings.led_blink);
        DotClient::instance().setEnabled(settings.encrypted_dns);
        WifiManager::instance().setTravelApSSID(settings.travel_ap_ssid);
        WifiManager::instance().setTravelApPassword(settings.travel_ap_password);
        UpstreamManager::instance().updateResolvers(settings.upstream_primary.c_str(), settings.upstream_fallback.c_str());
        DotClient::instance().setResolvers(settings.upstream_primary.c_str(), settings.upstream_fallback.c_str());

        addApiSecurityHeaders(_server);
        _server.send(200, "application/json", "{\"success\":true,\"message\":\"Settings saved successfully!\"}");
    } else {
        sendJsonError(_server, 400, "Unknown list/settings type");
    }
}

// True if `domain` is already an entry in a one-domain-per-line list (same rules as
// BlocklistManager::parseDomainLists: trimmed, lowercased, '#' comments ignored)
static bool listContainsDomain(const String& list, const String& domain) {
    return listContainsDomainStr(list.c_str(), domain.c_str());
}

void WebDashboard::handleApiAction() {
    if (!isAllowedHost()) {
        sendJsonError(_server, 403, "Forbidden: invalid Host header");
        return;
    }
    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);
    if (!checkAuth(settings)) return;

    JsonDocument doc;
    if (!requireJsonBody(_server, MAX_JSON_ACTION_BYTES, doc)) return;

    String action = doc["action"].isNull() ? "" : doc["action"].as<String>();

    if (action == "reload") {
        if (BlocklistManager::instance().requestRefresh()) {
            addApiSecurityHeaders(_server);
            _server.send(200, "application/json", "{\"success\":true,\"message\":\"Blocklist download & rebuild started.\"}");
        } else {
            sendJsonError(_server, 409, "A blocklist update is already running.");
        }
    } else if (action == "pause") {
        uint32_t duration = doc["duration"].isNull() ? 300 : doc["duration"].as<uint32_t>();
        BlocklistManager::instance().pauseBlocking(duration);
        addApiSecurityHeaders(_server);
        _server.send(200, "application/json", "{\"success\":true,\"message\":\"Ad-blocking paused successfully!\"}");
    } else if (action == "resume") {
        BlocklistManager::instance().resumeBlocking();
        addApiSecurityHeaders(_server);
        _server.send(200, "application/json", "{\"success\":true,\"message\":\"Ad-blocking resumed!\"}");
    } else if (action == "set_mode") {
        String modeStr = doc["mode"].isNull() ? "home" : doc["mode"].as<String>();
        OperatingMode mode = (modeStr == "travel") ? MODE_TRAVEL : MODE_HOME;
        // Switch ~1s later from loopWorker so this reply reaches the browser before Wi-Fi drops
        if (!WifiManager::instance().requestOperatingMode(mode)) {
            sendJsonError(_server, 400, "Set up Home Wi-Fi in the Settings tab first.");
            return;
        }
        addApiSecurityHeaders(_server);
        if (mode == MODE_HOME) {
            _server.send(200, "application/json", "{\"success\":true,\"message\":\"Switching to Home mode. Reconnect to your home Wi-Fi, then open http://planck.local or Planck's static IP.\"}");
        } else {
            _server.send(200, "application/json", "{\"success\":true,\"message\":\"Switching to Travel mode. Join the Planck Wi-Fi, then open http://192.168.4.1.\"}");
        }
    } else if (action == "portal_login") {
        uint32_t reqDuration = doc["duration"].isNull() ? 300 : doc["duration"].as<uint32_t>();
        uint32_t actualDuration = clampTimerDurationSec(reqDuration);
        if (actualDuration == 0) {
            sendJsonError(_server, 400, "Duration must be greater than 0 seconds.");
            return;
        }
        BlocklistManager::instance().startPortalLogin(actualDuration);
        char msg[96];
        if (actualDuration >= 60 && (actualDuration % 60) == 0) {
            uint32_t mins = actualDuration / 60;
            snprintf(msg, sizeof(msg), "Portal login bypass active for %u minute%s!",
                     (unsigned int)mins, mins == 1 ? "" : "s");
        } else {
            snprintf(msg, sizeof(msg), "Portal login bypass active for %u second%s!",
                     (unsigned int)actualDuration, actualDuration == 1 ? "" : "s");
        }
        JsonDocument res;
        res["success"] = true;
        res["message"] = msg;
        res["duration"] = actualDuration;
        sendJsonDoc(_server, 200, res);
    } else if (action == "portal_login_end") {
        BlocklistManager::instance().endPortalLogin();
        addApiSecurityHeaders(_server);
        _server.send(200, "application/json", "{\"success\":true,\"message\":\"Portal login bypass ended. Blocking resumed!\"}");
    } else if (action == "set_low_power") {
        bool enable = doc["enable"].isNull() ? false : doc["enable"].as<bool>();
        settings.low_power_mode = enable;
        if (!StorageManager::instance().saveSettings(settings)) {
            sendJsonError(_server, 500, "Failed to save power mode setting.");
            return;
        }
        BatteryManager::instance().setLowPowerMode(enable);
        addApiSecurityHeaders(_server);
        _server.send(200, "application/json", "{\"success\":true,\"message\":\"Power mode updated!\"}");
    } else if (action == "wifi_connect") {
        String ssid = doc["ssid"].isNull() ? "" : doc["ssid"].as<String>();
        String pass = doc["wifi_password"].isNull() ? "" : doc["wifi_password"].as<String>();
        ssid.trim();

        if (ssid.length() == 0 || ssid.length() > 32) {
            sendJsonError(_server, 400, "Network name must be 1-32 characters.");
            return;
        }
        if (pass.length() > 0 && (pass.length() < 8 || pass.length() > 63)) {
            sendJsonError(_server, 400, "Wi-Fi password must be 8-63 characters.");
            return;
        }

        // If password wasn't provided, look it up in saved list
        if (pass.length() == 0) {
            std::vector<UpstreamNetwork> saved;
            StorageManager::instance().loadTravelNetworks(saved);
            for (const auto& net : saved) {
                if (net.ssid.equals(ssid)) {
                    pass = net.password;
                    break;
                }
            }
        }

        // Join ~1s later from loopWorker: with one radio, the hotspot has to move to the upstream
        // network's channel, which briefly drops the phone that sent this request
        if (!WifiManager::instance().requestUpstreamConnect(ssid, pass)) {
            sendJsonError(_server, 400, "Joining a network needs Travel mode and a network name.");
            return;
        }
        addApiSecurityHeaders(_server);
        _server.send(200, "application/json", "{\"success\":true,\"message\":\"Connecting... Planck's hotspot moves to that network's channel, so your phone may drop off for a few seconds. If it does, rejoin Planck.\"}");
    } else if (action == "set_home_wifi") {
        String ssid = doc["ssid"].isNull() ? "" : doc["ssid"].as<String>();
        String staticIp = doc["static_ip"].isNull() ? "" : doc["static_ip"].as<String>();
        String gateway = doc["gateway"].isNull() ? "" : doc["gateway"].as<String>();
        String subnet = doc["subnet"].isNull() ? "" : doc["subnet"].as<String>();
        ssid.trim();
        staticIp.trim();
        gateway.trim();
        subnet.trim();

        if (ssid.length() > 32) {
            sendJsonError(_server, 400, "Network name is longer than 32 characters.");
            return;
        }
        IPAddress parsed;
        if (staticIp.length() > 0 && (!isValidNonZeroIpv4(staticIp, parsed) || !isValidNonZeroIpv4(gateway, parsed))) {
            sendJsonError(_server, 400, "A static IP needs a valid non-zero IP address and gateway.");
            return;
        }
        if (gateway.length() > 0 && !isValidNonZeroIpv4(gateway, parsed)) {
            sendJsonError(_server, 400, "Invalid gateway IP address.");
            return;
        }
        if (subnet.length() > 0 && !isValidSubnetMask(subnet)) {
            sendJsonError(_server, 400, "Invalid subnet mask.");
            return;
        }

        if (!doc["wifi_password"].isNull()) {
            String pass = doc["wifi_password"].as<String>();
            if (pass.length() > 0 && (pass.length() < 8 || pass.length() > 63)) {
                sendJsonError(_server, 400, "Wi-Fi password must be 8-63 characters.");
                return;
            }
            settings.home_password = pass;
        } else if (ssid != settings.home_ssid) {
            settings.home_password = ""; // new network, no password given: treat as open
        }

        settings.home_ssid = ssid;
        settings.home_static_ip = ssid.length() > 0 ? staticIp : "";
        settings.home_gateway = ssid.length() > 0 ? gateway : "";
        settings.home_subnet = ssid.length() > 0 ? subnet : "";
        if (ssid.length() == 0) settings.home_password = "";
        if (!StorageManager::instance().saveSettings(settings)) {
            sendJsonError(_server, 500, "Failed to save Home Wi-Fi settings.");
            return;
        }

        addApiSecurityHeaders(_server);
        if (WifiManager::instance().isTravelMode()) {
            _server.send(200, "application/json", "{\"success\":true,\"message\":\"Home Wi-Fi saved. Switch to Home mode to use it.\",\"rebooting\":false}");
        } else {
            _server.send(200, "application/json", "{\"success\":true,\"message\":\"Home Wi-Fi saved. Rebooting to apply...\",\"rebooting\":true}");
            scheduleReboot(600);
        }
    } else if (action == "wifi_forget") {
        String ssid = doc["ssid"].isNull() ? "" : doc["ssid"].as<String>();
        ssid.trim();
        if (ssid.length() == 0) {
            sendJsonError(_server, 400, "Missing network name.");
            return;
        }
        if (!StorageManager::instance().removeTravelNetwork(ssid)) {
            std::vector<UpstreamNetwork> saved;
            StorageManager::instance().loadTravelNetworks(saved);
            for (const auto& net : saved) {
                if (net.ssid.equals(ssid)) {
                    sendJsonError(_server, 500, "Failed to update saved travel networks.");
                    return;
                }
            }
            sendJsonError(_server, 404, "Saved network not found.");
            return;
        }
        addApiSecurityHeaders(_server);
        _server.send(200, "application/json", "{\"success\":true,\"message\":\"Network forgotten!\"}");
    } else if (action == "name_device") {
        String ip = doc["ip"].isNull() ? "" : doc["ip"].as<String>();
        String name = doc["name"].isNull() ? "" : doc["name"].as<String>();
        ip.trim();
        name.trim();
        String canonIp;
        if (!isValidDeviceIp(ip, canonIp)) {
            sendJsonError(_server, 400, "Invalid device address.");
            return;
        }
        if (name.length() > 32) {
            sendJsonError(_server, 400, "Device names can be up to 32 characters.");
            return;
        }
        if (!StorageManager::instance().setDeviceName(canonIp, name)) {
            sendJsonError(_server, 500, "Couldn't save the name (too many named devices?).");
            return;
        }
        addApiSecurityHeaders(_server);
        _server.send(200, "application/json", name.length() ? "{\"success\":true,\"message\":\"Device renamed.\"}"
                                                             : "{\"success\":true,\"message\":\"Device name cleared.\"}");
    } else if (action == "quick_allow") {
        String domain = doc["domain"].isNull() ? "" : doc["domain"].as<String>();
        normalizeDomainInput(domain);
        if (!isValidDomainInput(domain)) {
            sendJsonError(_server, 400, "Invalid domain format.");
            return;
        }
        String allowlist = StorageManager::instance().loadAllowlist();
        if (!listContainsDomain(allowlist, domain)) {
            size_t addedBytes = (allowlist.length() > 0 && !allowlist.endsWith("\n") ? 1 : 0) + domain.length() + 1;
            if (allowlist.length() + addedBytes > MAX_JSON_LISTS_BYTES) {
                sendJsonError(_server, 413, "Allowlist has reached the 32 KB limit.");
                return;
            }
            if (allowlist.length() > 0 && !allowlist.endsWith("\n")) allowlist += "\n";
            allowlist += domain + "\n";
            if (!StorageManager::instance().saveAllowlist(allowlist)) {
                sendJsonError(_server, 500, "Failed to save allowlist.");
                return;
            }
            BlocklistManager::instance().updateAllowlist(allowlist);
        }
        addApiSecurityHeaders(_server);
        _server.send(200, "application/json", "{\"success\":true,\"message\":\"Domain added to Allowlist!\"}");
    } else if (action == "quick_block") {
        String domain = doc["domain"].isNull() ? "" : doc["domain"].as<String>();
        normalizeDomainInput(domain);
        if (!isValidDomainInput(domain)) {
            sendJsonError(_server, 400, "Invalid domain format.");
            return;
        }
        String blacklist = StorageManager::instance().loadBlacklist();
        if (!listContainsDomain(blacklist, domain)) {
            size_t addedBytes = (blacklist.length() > 0 && !blacklist.endsWith("\n") ? 1 : 0) + domain.length() + 1;
            if (blacklist.length() + addedBytes > MAX_JSON_LISTS_BYTES) {
                sendJsonError(_server, 413, "Blacklist has reached the 32 KB limit.");
                return;
            }
            if (blacklist.length() > 0 && !blacklist.endsWith("\n")) blacklist += "\n";
            blacklist += domain + "\n";
            if (!StorageManager::instance().saveBlacklist(blacklist)) {
                sendJsonError(_server, 500, "Failed to save custom blacklist.");
                return;
            }
            BlocklistManager::instance().updateBlacklist(blacklist);
        }
        addApiSecurityHeaders(_server);
        _server.send(200, "application/json", "{\"success\":true,\"message\":\"Domain added to Blacklist!\"}");
    } else if (action == "reset_stats") {
        StatsManager::instance().resetStats();
        g_topCacheValid = false;
        g_cachedTopBlocked.clear();
        g_cachedTopQueried.clear();
        addApiSecurityHeaders(_server);
        _server.send(200, "application/json", "{\"success\":true,\"message\":\"Query statistics reset.\"}");
    } else {
        sendJsonError(_server, 400, "Unknown action");
    }
}

void WebDashboard::handleApiQueries() {
    if (!isAllowedHost()) {
        sendJsonError(_server, 403, "Forbidden: invalid Host header");
        return;
    }
    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);
    if (!checkAuth(settings)) return;

    size_t limit = 50;
    if (_server.hasArg("limit")) {
        long v = _server.arg("limit").toInt();
        if (v < 1) v = 1;
        if (v > 500) v = 500;
        limit = static_cast<size_t>(v);
    }

    size_t offset = 0;
    if (_server.hasArg("offset")) {
        long v = _server.arg("offset").toInt();
        if (v > 0) offset = static_cast<size_t>(v);
    }

    bool filterStatus = false;
    bool statusAllowGroup = false; // "allowed" matches both forwarded (1) and cache hit (2)
    uint8_t statusValue = 0;
    if (_server.hasArg("status")) {
        String st = _server.arg("status");
        st.trim();
        st.toLowerCase();
        if (st.length() > 0 && st != "all") {
            filterStatus = true;
            if (st == "0" || st == "blocked") statusValue = STATUS_BLOCKED;
            else if (st == "1" || st == "forwarded") statusValue = STATUS_FORWARDED;
            else if (st == "2" || st == "cached" || st == "cache" || st == "cache_hit") statusValue = STATUS_CACHE_HIT;
            else if (st == "3" || st == "local") statusValue = STATUS_LOCAL_DNS;
            else if (st == "allowed") statusAllowGroup = true;
            else {
                sendJsonError(_server, 400, "Invalid status filter.");
                return;
            }
        }
    }

    String querySub = _server.hasArg("q") ? _server.arg("q") : "";
    querySub.trim();
    querySub.toLowerCase();

    String clientFilter = _server.hasArg("client") ? _server.arg("client") : "";
    clientFilter.trim();

    StatsManager& stats = StatsManager::instance();
    size_t cap = stats.getLogCapacity();
    QueryLogEntry* log = cap ? static_cast<QueryLogEntry*>(heap_caps_malloc(cap * sizeof(QueryLogEntry), MALLOC_CAP_SPIRAM)) : nullptr;
    if (!log && cap > 0) {
        log = static_cast<QueryLogEntry*>(malloc(cap * sizeof(QueryLogEntry)));
    }
    size_t count = log ? stats.snapshotLog(log) : 0;

    JsonDocument doc(SpiRamAllocator::instance());
    JsonArray arr = doc.to<JsonArray>();

    uint32_t nowSec = uptimeSeconds();
    size_t totalMatched = 0;
    size_t added = 0;

    // Iterate newest-first (snapshotLog returns oldest-first)
    for (size_t rev = count; rev > 0; --rev) {
        const QueryLogEntry& entry = log[rev - 1];

        if (filterStatus) {
            if (statusAllowGroup) {
                if (entry.status == STATUS_BLOCKED) continue;
            } else if (entry.status != statusValue) {
                continue;
            }
        }

        char ipBuf[48];
        entry.client.format(ipBuf, sizeof(ipBuf));

        if (clientFilter.length() > 0 && !clientFilter.equalsIgnoreCase(ipBuf)) {
            continue;
        }

        if (querySub.length() > 0) {
            String domLower(entry.domain);
            domLower.toLowerCase();
            String ipLower(ipBuf);
            ipLower.toLowerCase();
            if (domLower.indexOf(querySub) < 0 && ipLower.indexOf(querySub) < 0) {
                continue;
            }
        }

        if (totalMatched >= offset && added < limit) {
            char qtypeStr[8];
            formatQtype(entry.qtype, qtypeStr, sizeof(qtypeStr));
            JsonObject obj = arr.add<JsonObject>();
            obj["domain"] = entry.domain;
            obj["client_ip"] = ipBuf;
            obj["qtype"] = qtypeStr;
            obj["status"] = static_cast<uint8_t>(entry.status);
            obj["time_ago"] = (nowSec >= entry.timestamp) ? (nowSec - entry.timestamp) : 0;
            obj["timestamp"] = entry.timestamp;
            added++;
        }
        totalMatched++;
    }

    if (log) heap_caps_free(log);

    _server.sendHeader("X-Total-Count", String(totalMatched));
    _server.sendHeader("X-Log-Count", String(count));
    _server.sendHeader("X-Offset", String(offset));
    _server.sendHeader("X-Limit", String(limit));
    sendJsonDoc(_server, 200, doc);
}

void WebDashboard::handleApiCustomDns() {
    if (!isAllowedHost()) {
        sendJsonError(_server, 403, "Forbidden: invalid Host header");
        return;
    }
    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);
    if (!checkAuth(settings)) return;

    if (_server.method() == HTTP_GET) {
        std::vector<CustomDnsRecord> list;
        StorageManager::instance().loadCustomDnsRecords(list);

        JsonDocument doc(SpiRamAllocator::instance());
        JsonArray arr = doc.to<JsonArray>();
        for (const auto& rec : list) {
            JsonObject obj = arr.add<JsonObject>();
            obj["domain"] = rec.domain;
            obj["ip"] = rec.ip;
        }

        sendJsonDoc(_server, 200, doc);
        return;
    }

    // POST
    JsonDocument doc;
    if (!requireJsonBody(_server, MAX_JSON_ACTION_BYTES, doc)) return;

    String action = doc["action"].isNull() ? "add" : doc["action"].as<String>();
    String domain = doc["domain"].isNull() ? "" : doc["domain"].as<String>();
    normalizeDomainInput(domain);

    if (action == "add") {
        String ip = doc["ip"].isNull() ? "" : doc["ip"].as<String>();
        ip.trim();
        if (!isValidDomainInput(domain)) {
            sendJsonError(_server, 400, "Invalid domain format.");
            return;
        }
        IPAddress parsedIp;
        if (!isValidNonZeroIpv4(ip, parsedIp)) {
            sendJsonError(_server, 400, "Invalid IPv4 address.");
            return;
        }
        if (StorageManager::instance().addCustomDnsRecord(domain, parsedIp.toString())) {
            addApiSecurityHeaders(_server);
            _server.send(200, "application/json", "{\"success\":true,\"message\":\"Custom DNS record added!\"}");
        } else {
            std::vector<CustomDnsRecord> list;
            StorageManager::instance().loadCustomDnsRecords(list);
            bool exists = false;
            for (const auto& rec : list) {
                if (rec.domain.equalsIgnoreCase(domain)) {
                    exists = true;
                    break;
                }
            }
            if (!exists && list.size() >= MAX_CUSTOM_DNS_LIMIT) {
                sendJsonError(_server, 400, "Custom DNS record limit (128) reached.");
                return;
            }
            sendJsonError(_server, 500, "Failed to save custom DNS record.");
        }
    } else if (action == "delete") {
        if (!isValidDomainInput(domain)) {
            sendJsonError(_server, 400, "Invalid domain format.");
            return;
        }
        if (StorageManager::instance().removeCustomDnsRecord(domain)) {
            addApiSecurityHeaders(_server);
            _server.send(200, "application/json", "{\"success\":true,\"message\":\"Custom DNS record deleted!\"}");
        } else {
            std::vector<CustomDnsRecord> list;
            StorageManager::instance().loadCustomDnsRecords(list);
            for (const auto& rec : list) {
                if (rec.domain.equalsIgnoreCase(domain)) {
                    sendJsonError(_server, 500, "Failed to delete custom DNS record.");
                    return;
                }
            }
            sendJsonError(_server, 404, "Record not found!");
        }
    } else {
        sendJsonError(_server, 400, "Unknown action");
    }
}

// Per-device counters since boot, plus blocked-lookup tallies from the rolling query log
// (the last RECENT_LOG_CAPACITY lookups). Company grouping happens in the page.
// Requires admin auth so client IPs, names, and blocked domains stay private.
void WebDashboard::handleApiDevices() {
    if (!isAllowedHost()) {
        sendJsonError(_server, 403, "Forbidden: invalid Host header");
        return;
    }
    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);
    if (!checkAuth(settings)) return;

    struct BlockedRef {
        uint64_t hash;
        ClientIpKey client;
        uint32_t idx;
    };
    static const size_t TOP_DOMAINS = 150;
    static const size_t TOP_PER_DEVICE = 3;

    StatsManager& stats = StatsManager::instance();
    size_t cap = stats.getLogCapacity();
    // Scratch space lives in PSRAM: internal RAM is too small for 2000 log entries
    QueryLogEntry* log = cap ? static_cast<QueryLogEntry*>(heap_caps_malloc(cap * sizeof(QueryLogEntry), MALLOC_CAP_SPIRAM)) : nullptr;
    BlockedRef* refs = cap ? static_cast<BlockedRef*>(heap_caps_malloc(cap * sizeof(BlockedRef), MALLOC_CAP_SPIRAM)) : nullptr;
    size_t logCount = (log && refs) ? stats.snapshotLog(log) : 0;

    size_t nBlocked = 0;
    for (size_t i = 0; i < logCount; ++i) {
        if (log[i].status != STATUS_BLOCKED || log[i].domain[0] == '\0') continue;
        refs[nBlocked++] = {fnv1a64(log[i].domain), log[i].client, static_cast<uint32_t>(i)};
    }

    JsonDocument doc(SpiRamAllocator::instance());
    uint32_t nowSec = uptimeSeconds();
    doc["uptime_sec"] = nowSec;
    doc["log_entries"] = logCount;
    doc["log_window_sec"] = (logCount && nowSec >= log[0].timestamp) ? (nowSec - log[0].timestamp) : 0;

    // Blocked lookups per domain: sort by hash, count each run, keep the biggest runs
    std::sort(refs, refs + nBlocked, [](const BlockedRef& a, const BlockedRef& b) { return a.hash < b.hash; });
    std::vector<std::pair<uint32_t, uint32_t>> runs; // (count, log index)
    for (size_t i = 0; i < nBlocked;) {
        size_t j = i;
        while (j < nBlocked && refs[j].hash == refs[i].hash) j++;
        runs.push_back({static_cast<uint32_t>(j - i), refs[i].idx});
        i = j;
    }
    size_t topN = std::min(TOP_DOMAINS, runs.size());
    std::partial_sort(runs.begin(), runs.begin() + topN, runs.end(),
                      [](const auto& a, const auto& b) { return a.first > b.first; });
    JsonArray arrBlocked = doc["blocked"].to<JsonArray>();
    for (size_t i = 0; i < topN; ++i) {
        JsonObject obj = arrBlocked.add<JsonObject>();
        obj["domain"] = log[runs[i].second].domain;
        obj["count"] = runs[i].first;
    }

    // Then per device: sort by (client, hash) so each device's domains are contiguous
    std::sort(refs, refs + nBlocked, [](const BlockedRef& a, const BlockedRef& b) {
        return a.client != b.client ? a.client < b.client : a.hash < b.hash;
    });

    std::vector<DeviceName> names;
    StorageManager::instance().loadDeviceNames(names);
    std::vector<ClientCounter> clients;
    stats.getClientCounters(clients);
    std::sort(clients.begin(), clients.end(), [](const ClientCounter& a, const ClientCounter& b) { return a.blocked > b.blocked; });

    JsonArray arrDevices = doc["devices"].to<JsonArray>();
    for (const auto& c : clients) {
        JsonObject obj = arrDevices.add<JsonObject>();
        char ipStr[48];
        c.ip.format(ipStr, sizeof(ipStr));
        String ip(ipStr);
        obj["ip"] = ip;
        for (const auto& n : names) {
            if (n.ip == ip) {
                obj["name"] = n.name;
                break;
            }
        }
        obj["total"] = c.total;
        obj["blocked"] = c.blocked;
        obj["last_seen_ago"] = nowSec >= c.lastSeenSec ? nowSec - c.lastSeenSec : 0;

        // This device's run of entries, then its biggest domains within it
        BlockedRef key{0, c.ip, 0};
        BlockedRef* first = std::lower_bound(refs, refs + nBlocked, key, [](const BlockedRef& a, const BlockedRef& b) { return a.client < b.client; });
        runs.clear();
        for (BlockedRef* r = first; r < refs + nBlocked && r->client == c.ip;) {
            BlockedRef* e = r;
            while (e < refs + nBlocked && e->client == c.ip && e->hash == r->hash) e++;
            runs.push_back({static_cast<uint32_t>(e - r), r->idx});
            r = e;
        }
        size_t topDev = std::min(TOP_PER_DEVICE, runs.size());
        std::partial_sort(runs.begin(), runs.begin() + topDev, runs.end(),
                          [](const auto& a, const auto& b) { return a.first > b.first; });
        JsonArray top = obj["top_blocked"].to<JsonArray>();
        for (size_t i = 0; i < topDev; ++i) {
            JsonObject t = top.add<JsonObject>();
            t["domain"] = log[runs[i].second].domain;
            t["count"] = runs[i].first;
        }
    }

    if (log) heap_caps_free(log);
    if (refs) heap_caps_free(refs);

    sendJsonDoc(_server, 200, doc);
}

// First-run setup: new admin and hotspot passwords, then Home or Travel mode and the Wi-Fi to use.
// No auth header is needed while the public default password is unchanged (see isSetupRequired).
void WebDashboard::handleApiSetup() {
    if (!isAllowedHost()) {
        sendJsonError(_server, 403, "Forbidden: invalid Host header");
        return;
    }
    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);
    if (!isSetupRequired(settings) && !checkAuth(settings)) return;

    JsonDocument doc;
    if (!requireJsonBody(_server, MAX_JSON_ACTION_BYTES, doc)) return;

    String adminPass = doc["admin_password"].isNull() ? "" : doc["admin_password"].as<String>();
    String hotspotPass = doc["hotspot_password"].isNull() ? "" : doc["hotspot_password"].as<String>();
    String modeStr = doc["mode"].isNull() ? "" : doc["mode"].as<String>();
    String ssid = doc["ssid"].isNull() ? "" : doc["ssid"].as<String>();
    String wifiPass = doc["wifi_password"].isNull() ? "" : doc["wifi_password"].as<String>();
    ssid.trim();

    const char* problem = adminPasswordProblem(adminPass);
    if (!problem && (hotspotPass.length() < 8 || hotspotPass.length() > 63)) problem = "Hotspot password must be 8-63 characters.";
    if (!problem && hotspotPass == adminPass) problem = "Use different admin and hotspot passwords.";
    if (!problem && modeStr != "home" && modeStr != "travel") problem = "Choose Home or Travel.";
    if (!problem && ssid.length() > 32) problem = "Network name is longer than 32 characters.";
    if (!problem && wifiPass.length() > 0 && (wifiPass.length() < 8 || wifiPass.length() > 63)) problem = "Wi-Fi password must be 8-63 characters.";
    OperatingMode mode = modeStr == "home" ? MODE_HOME : MODE_TRAVEL;
    WifiManager& wifi = WifiManager::instance();
    if (!problem && mode == MODE_HOME && ssid.length() == 0 && !wifi.hasHomeCredentials()) problem = "Pick the Wi-Fi network Planck should join.";
    if (problem) {
        sendJsonError(_server, 400, problem);
        return;
    }

    bool wasTravel = wifi.isTravelMode();
    bool homeNetworkChanged = false;
    bool hotspotPasswordChanged = hotspotPass != settings.travel_ap_password;
    settings.admin_password = adminPass;
    settings.travel_ap_password = hotspotPass; // used the next time the hotspot starts
    if (mode == MODE_HOME && ssid.length() > 0) {
        homeNetworkChanged = ssid != settings.home_ssid || wifiPass != settings.home_password;
        settings.home_ssid = ssid;
        settings.home_password = wifiPass;
        if (homeNetworkChanged) {
            settings.home_static_ip = ""; // DHCP; a static IP can be set later in Settings
            settings.home_gateway = "";
            settings.home_subnet = "";
        }
    }
    if (!StorageManager::instance().saveSettings(settings)) {
        sendJsonError(_server, 500, "Failed to save setup settings.");
        return;
    }
    invalidateAllSessions();
    wifi.setTravelApPassword(hotspotPass);

    // Radio changes happen ~1 s after this reply (or via reboot), so the phone gets the answer first.
    // A running hotspot keeps its old password until it restarts, so staying in Travel mode with a
    // new hotspot password reboots; otherwise the published default would keep letting people in.
    bool reboot = (mode == MODE_HOME && !wasTravel && homeNetworkChanged) ||
                  (mode == MODE_TRAVEL && wasTravel && hotspotPasswordChanged);
    if (mode == MODE_TRAVEL && ssid.length() > 0) {
        if (wasTravel && !reboot) {
            wifi.requestUpstreamConnect(ssid, wifiPass);
        } else if (!StorageManager::instance().addOrUpdateTravelNetwork(ssid, wifiPass)) {
            sendJsonError(_server, 500, "Failed to save travel network.");
            return;
        }
    }
    if (wasTravel != (mode == MODE_TRAVEL)) {
        wifi.requestOperatingMode(mode);
    }

    JsonDocument res(SpiRamAllocator::instance());
    res["success"] = true;
    res["message"] = "Setup saved.";
    res["mode"] = modeStr;
    res["hostname"] = MDNS_HOSTNAME;
    res["ap_ip"] = wifi.getApIP().toString();
    res["mode_changing"] = wasTravel != (mode == MODE_TRAVEL);
    // Leaving the hotspot for Home restarts the board (see WifiManager::setOperatingMode)
    bool restarts = reboot || (wasTravel && mode == MODE_HOME);
    res["rebooting"] = restarts;
    if (!restarts) {
        char token[49];
        if (createSession(token, sizeof(token))) {
            _server.sendHeader("X-Session-Token", token);
            res["token"] = token;
        }
    }
    sendJsonDoc(_server, 200, res);

    if (reboot) {
        scheduleReboot(600);
    }
}

void WebDashboard::handleApiBackup() {
    if (!isAllowedHost()) {
        sendJsonError(_server, 403, "Forbidden: invalid Host header");
        return;
    }
    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);
    if (!checkAuth(settings)) return;

    JsonDocument doc(SpiRamAllocator::instance());
    doc["backup_version"] = 1;
    doc["firmware_version"] = PLANCK_VERSION;

    // Only non-secret settings are exported (never admin, hotspot, home, or travel passwords)
    JsonObject st = doc["settings"].to<JsonObject>();
    st["operating_mode"] = (settings.operating_mode == MODE_TRAVEL) ? "travel" : "home";
    st["block_subdomains"] = settings.block_subdomains;
    st["led_blink"] = settings.led_blink;
    st["low_power_mode"] = settings.low_power_mode;
    st["encrypted_dns"] = settings.encrypted_dns;
    st["upstream_primary"] = settings.upstream_primary;
    st["upstream_fallback"] = settings.upstream_fallback;
    st["travel_ap_ssid"] = settings.travel_ap_ssid;
    st["home_ssid"] = settings.home_ssid;
    st["home_static_ip"] = settings.home_static_ip;
    st["home_gateway"] = settings.home_gateway;
    st["home_subnet"] = settings.home_subnet;

    doc["allowlist"] = StorageManager::instance().loadAllowlist();
    doc["blacklist"] = StorageManager::instance().loadBlacklist();

    std::vector<CustomDnsRecord> dnsRecords;
    StorageManager::instance().loadCustomDnsRecords(dnsRecords);
    JsonArray arrDns = doc["custom_dns"].to<JsonArray>();
    for (const auto& rec : dnsRecords) {
        JsonObject o = arrDns.add<JsonObject>();
        o["domain"] = rec.domain;
        o["ip"] = rec.ip;
    }

    std::vector<DeviceName> names;
    StorageManager::instance().loadDeviceNames(names);
    JsonArray arrNames = doc["device_names"].to<JsonArray>();
    for (const auto& dn : names) {
        JsonObject o = arrNames.add<JsonObject>();
        o["ip"] = dn.ip;
        o["name"] = dn.name;
    }

    _server.sendHeader("Content-Disposition", "attachment; filename=\"planck-backup.json\"");
    sendJsonDoc(_server, 200, doc);
}

bool OtaRequestHandler::handle(WebServer& server, HTTPMethod method, const String& uri) {
    if (!canHandle(server, method, uri)) return false;

    if (g_otaState.rejected) {
        if (g_otaState.statusCode == 429 && g_otaState.retryAfterSec > 0) {
            server.sendHeader("Retry-After", String(g_otaState.retryAfterSec));
        }
        sendJsonError(server, g_otaState.statusCode, g_otaState.errorMsg.c_str());
        g_otaState.reset();
        return true;
    }
    if (!g_otaState.started || g_otaState.totalWritten == 0) {
        sendJsonError(server, 400, "No firmware file uploaded.");
        g_otaState.reset();
        return true;
    }
    if (!g_otaState.succeeded) {
        sendJsonError(server, 400, "Firmware update incomplete.");
        g_otaState.reset();
        return true;
    }

    JsonDocument res;
    res["success"] = true;
    res["message"] = "Firmware updated! Rebooting Planck...";
    res["bytes"] = g_otaState.totalWritten;
    res["rebooting"] = true;
    sendJsonDoc(server, 200, res);

    g_otaState.reset();
    // Schedule reboot via loopWorker() so the 200 JSON response flushes cleanly first
    WebDashboard::instance().scheduleReboot(600);
    return true;
}

bool RestoreRequestHandler::handle(WebServer& server, HTTPMethod method, const String& uri) {
    if (!canHandle(server, method, uri)) return false;

    if (g_restoreState.rejected) {
        if (g_restoreState.statusCode == 429 && g_restoreState.retryAfterSec > 0) {
            server.sendHeader("Retry-After", String(g_restoreState.retryAfterSec));
        }
        int code = g_restoreState.statusCode;
        String msg = g_restoreState.errorMsg;
        g_restoreState.reset();
        sendJsonError(server, code, msg.c_str());
        return true;
    }
    if (g_restoreState.aborted || !g_restoreState.buf || g_restoreState.len == 0) {
        g_restoreState.reset();
        sendJsonError(server, 400, "Empty or aborted restore payload.");
        return true;
    }

    JsonDocument doc(SpiRamAllocator::instance());
    DeserializationError err = deserializeJson(doc, g_restoreState.buf, g_restoreState.len);
    g_restoreState.reset();
    if (err || !doc.is<JsonObject>()) {
        sendJsonError(server, 400, "Invalid backup JSON.");
        return true;
    }

    // Validate all sections before applying any changes
    String allowlist;
    bool hasAllow = !doc["allowlist"].isNull();
    if (hasAllow) {
        if (!doc["allowlist"].is<const char*>()) {
            sendJsonError(server, 400, "allowlist must be a string.");
            return true;
        }
        allowlist = doc["allowlist"].as<String>();
        if (allowlist.length() > MAX_JSON_LISTS_BYTES) {
            sendJsonError(server, 413, "Allowlist in backup exceeds 32 KB.");
            return true;
        }
    }

    String blacklist;
    bool hasBlock = !doc["blacklist"].isNull();
    if (hasBlock) {
        if (!doc["blacklist"].is<const char*>()) {
            sendJsonError(server, 400, "blacklist must be a string.");
            return true;
        }
        blacklist = doc["blacklist"].as<String>();
        if (blacklist.length() > MAX_JSON_LISTS_BYTES) {
            sendJsonError(server, 413, "Blacklist in backup exceeds 32 KB.");
            return true;
        }
    }

    std::vector<CustomDnsRecord> newDns;
    bool hasDns = !doc["custom_dns"].isNull();
    if (hasDns) {
        if (!doc["custom_dns"].is<JsonArray>()) {
            sendJsonError(server, 400, "custom_dns must be an array.");
            return true;
        }
        JsonArray arr = doc["custom_dns"].as<JsonArray>();
        if (arr.size() > MAX_CUSTOM_DNS_LIMIT) {
            sendJsonError(server, 400, "Too many custom DNS records (max 128).");
            return true;
        }
        for (JsonVariant v : arr) {
            if (!v.is<JsonObject>()) {
                sendJsonError(server, 400, "Invalid custom_dns entry.");
                return true;
            }
            String d = v["domain"].isNull() ? "" : v["domain"].as<String>();
            String ip = v["ip"].isNull() ? "" : v["ip"].as<String>();
            normalizeDomainInput(d);
            ip.trim();
            IPAddress parsed;
            if (!isValidDomainInput(d) || !isValidNonZeroIpv4(ip, parsed)) {
                sendJsonError(server, 400, "Invalid domain or IPv4 in custom_dns.");
                return true;
            }
            newDns.push_back({d, parsed.toString()});
        }
    }

    std::vector<DeviceName> newNames;
    bool hasNames = !doc["device_names"].isNull();
    if (hasNames) {
        if (!doc["device_names"].is<JsonArray>()) {
            sendJsonError(server, 400, "device_names must be an array.");
            return true;
        }
        JsonArray arr = doc["device_names"].as<JsonArray>();
        if (arr.size() > MAX_DEVICE_NAMES_LIMIT) {
            sendJsonError(server, 400, "Too many device names (max 64).");
            return true;
        }
        for (JsonVariant v : arr) {
            if (!v.is<JsonObject>()) {
                sendJsonError(server, 400, "Invalid device_names entry.");
                return true;
            }
            String ip = v["ip"].isNull() ? "" : v["ip"].as<String>();
            String name = v["name"].isNull() ? "" : v["name"].as<String>();
            ip.trim();
            name.trim();
            String canonIp;
            if (!isValidDeviceIp(ip, canonIp) || name.length() == 0 || name.length() > 32) {
                sendJsonError(server, 400, "Invalid device IP or name in device_names.");
                return true;
            }
            newNames.push_back({canonIp, name});
        }
    }

    SystemSettings settings;
    StorageManager::instance().loadSettings(settings);
    bool hasSettings = !doc["settings"].isNull();
    if (hasSettings) {
        if (!doc["settings"].is<JsonObject>()) {
            sendJsonError(server, 400, "settings must be an object.");
            return true;
        }
        JsonObject st = doc["settings"].as<JsonObject>();
        IPAddress parsed;
        if (!st["upstream_primary"].isNull()) {
            String up1 = st["upstream_primary"].as<String>();
            up1.trim();
            if (!isValidNonZeroIpv4(up1, parsed)) {
                sendJsonError(server, 400, "Invalid upstream_primary in backup.");
                return true;
            }
            settings.upstream_primary = parsed.toString();
        }
        if (!st["upstream_fallback"].isNull()) {
            String up2 = st["upstream_fallback"].as<String>();
            up2.trim();
            if (!isValidNonZeroIpv4(up2, parsed)) {
                sendJsonError(server, 400, "Invalid upstream_fallback in backup.");
                return true;
            }
            settings.upstream_fallback = parsed.toString();
        }
        if (!st["travel_ap_ssid"].isNull()) {
            String apSsid = st["travel_ap_ssid"].as<String>();
            apSsid.trim();
            if (apSsid.length() == 0 || apSsid.length() > 32) {
                sendJsonError(server, 400, "Invalid travel_ap_ssid in backup.");
                return true;
            }
            settings.travel_ap_ssid = apSsid;
        }
        if (!st["home_ssid"].isNull()) {
            String hSsid = st["home_ssid"].as<String>();
            hSsid.trim();
            if (hSsid.length() > 32) {
                sendJsonError(server, 400, "Invalid home_ssid in backup.");
                return true;
            }
            if (hSsid != settings.home_ssid) {
                settings.home_password = ""; // don't carry old network's password onto a different SSID
            }
            settings.home_ssid = hSsid;
        }
        if (!st["home_static_ip"].isNull()) {
            String sip = st["home_static_ip"].as<String>();
            sip.trim();
            if (sip.length() > 0 && !isValidNonZeroIpv4(sip, parsed)) {
                sendJsonError(server, 400, "Invalid home_static_ip in backup.");
                return true;
            }
            settings.home_static_ip = sip.length() > 0 ? parsed.toString() : "";
        }
        if (!st["home_gateway"].isNull()) {
            String gw = st["home_gateway"].as<String>();
            gw.trim();
            if (gw.length() > 0 && !isValidNonZeroIpv4(gw, parsed)) {
                sendJsonError(server, 400, "Invalid home_gateway in backup.");
                return true;
            }
            settings.home_gateway = gw.length() > 0 ? parsed.toString() : "";
        }
        if (!st["home_subnet"].isNull()) {
            String sub = st["home_subnet"].as<String>();
            sub.trim();
            if (sub.length() > 0 && !isValidSubnetMask(sub)) {
                sendJsonError(server, 400, "Invalid home_subnet in backup.");
                return true;
            }
            settings.home_subnet = sub;
        }
        if (settings.home_static_ip.length() > 0 && settings.home_gateway.length() == 0) {
            sendJsonError(server, 400, "Static IP in backup requires home_gateway.");
            return true;
        }
        if (!st["block_subdomains"].isNull()) settings.block_subdomains = st["block_subdomains"].as<bool>();
        if (!st["led_blink"].isNull()) settings.led_blink = st["led_blink"].as<bool>();
        if (!st["low_power_mode"].isNull()) settings.low_power_mode = st["low_power_mode"].as<bool>();
        if (!st["encrypted_dns"].isNull()) settings.encrypted_dns = st["encrypted_dns"].as<bool>();
    }

    // Apply validated changes
    if (hasSettings) {
        if (!StorageManager::instance().saveSettings(settings)) {
            sendJsonError(server, 500, "Failed to save restored settings.");
            return true;
        }
        BlocklistManager::instance().setBlockSubdomains(settings.block_subdomains);
        DnsServer::instance().setLedBlink(settings.led_blink);
        BatteryManager::instance().setLowPowerMode(settings.low_power_mode);
        DotClient::instance().setEnabled(settings.encrypted_dns);
        WifiManager::instance().setTravelApSSID(settings.travel_ap_ssid);
        UpstreamManager::instance().updateResolvers(settings.upstream_primary.c_str(), settings.upstream_fallback.c_str());
        DotClient::instance().setResolvers(settings.upstream_primary.c_str(), settings.upstream_fallback.c_str());
    }
    if (hasAllow) {
        if (!StorageManager::instance().saveAllowlist(allowlist)) {
            sendJsonError(server, 500, "Failed to save restored allowlist.");
            return true;
        }
        BlocklistManager::instance().updateAllowlist(allowlist);
    }
    if (hasBlock) {
        if (!StorageManager::instance().saveBlacklist(blacklist)) {
            sendJsonError(server, 500, "Failed to save restored blacklist.");
            return true;
        }
        BlocklistManager::instance().updateBlacklist(blacklist);
    }
    if (hasDns) {
        if (!StorageManager::instance().saveCustomDnsRecords(newDns)) {
            sendJsonError(server, 500, "Failed to save restored custom DNS records.");
            return true;
        }
    }
    if (hasNames) {
        std::vector<DeviceName> existingNames;
        StorageManager::instance().loadDeviceNames(existingNames);
        for (const auto& oldDn : existingNames) {
            bool kept = false;
            for (const auto& newDn : newNames) {
                if (oldDn.ip == newDn.ip) {
                    kept = true;
                    break;
                }
            }
            if (!kept) StorageManager::instance().setDeviceName(oldDn.ip, "");
        }
        for (const auto& newDn : newNames) {
            if (!StorageManager::instance().setDeviceName(newDn.ip, newDn.name)) {
                sendJsonError(server, 500, "Failed to save restored device names.");
                return true;
            }
        }
    }

    g_restoreState.reset();
    JsonDocument res;
    res["success"] = true;
    res["message"] = "Backup restored successfully!";
    sendJsonDoc(server, 200, res);
    return true;
}

void WebDashboard::handleNotFound() {
    // If in travel mode and user requests a random URL, redirect to dashboard (Captive Portal)
    if (WifiManager::instance().isTravelMode()) {
        handleCaptivePortal();
    } else {
        _server.send(404, "text/plain", "Not Found");
    }
}
