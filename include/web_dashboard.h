#pragma once
#include <Arduino.h>
#include <WebServer.h>
#include <esp_system.h>

struct SystemSettings;

class WebDashboard {
public:
    static WebDashboard& instance();

    bool begin(uint16_t port = 80);
    void loopWorker(); // Called in loop() (Core 1)
    void scheduleReboot(uint32_t delayMs = 600);
    bool checkHostAndAuthSilent(int& outStatus, const char*& outMsg, uint32_t& outRetryAfter);

private:
    WebDashboard();
    WebServer _server;

    // Failed-login throttling, tracked per client IP so one client can't lock out others
    struct AuthThrottle {
        uint32_t ip;            // 0 = unused slot
        uint8_t failures;       // saturates at 255
        uint32_t lockedUntilMs;
        uint32_t lastFailureMs;
    };
    static const int AUTH_THROTTLE_SLOTS = 8;
    AuthThrottle _authThrottle[AUTH_THROTTLE_SLOTS] = {};

    // Global aggregate failure backoff to resist multi-IP password sprays
    uint16_t _globalAuthFailures = 0;
    uint32_t _globalAuthLastFailureMs = 0;
    uint32_t _globalAuthLockedUntilMs = 0;

    // Ephemeral session tokens (issued by POST /api/auth/login or setup, kept in RAM)
    struct AuthSession {
        bool active = false;
        char token[49] = {0}; // 24 random bytes -> 48 hex chars + NUL
        uint32_t lastUsedMs = 0;
    };
    static const int MAX_SESSIONS = 4;
    static const uint32_t SESSION_IDLE_TTL_MS = 30UL * 60UL * 1000UL;
    AuthSession _sessions[MAX_SESSIONS] = {};

    // Deferred reboot (so HTTP responses flush cleanly before ESP.restart())
    bool _pendingReboot = false;
    uint32_t _pendingRebootAtMs = 0;

    // Boot-time telemetry cached once at startup
    bool _coredumpPresent = false;
    esp_reset_reason_t _resetReason = ESP_RST_UNKNOWN;

    bool isAllowedHost() const;
    bool verifyPassword(const String& candidate, const SystemSettings& settings,
                        int& outStatus, const char*& outError, uint32_t& outRetryAfterSec);
    bool verifySessionToken(const String& token);
    bool createSession(char* outToken, size_t outCap);
    void invalidateAllSessions();
    bool checkAuth(const SystemSettings& settings);
    bool checkOptionalAuth(const SystemSettings& settings, bool& outBadAuth,
                           int& outStatus, const char*& outError, uint32_t& outRetryAfterSec);

    void handleRoot();
    void handleApiAuthLogin();
    void handleApiAuthLogout();
    void handleApiStats();
    void handleApiLists();
    void handleApiAction();
    void handleApiWifiScan();
    void handleApiQueries();
    void handleApiCustomDns();
    void handleApiDevices();
    void handleApiSetup();
    void handleApiBackup();
    void handleCaptivePortal();
    void handleNotFound();
};
