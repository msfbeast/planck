#pragma once
#include <Arduino.h>
#include <atomic>
#include <stdint.h>
#include <stddef.h>
#include <vector>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>

class BlocklistManager {
public:
    static BlocklistManager& instance();

    bool begin();

    // Query checking (called from DNS task on Core 1)
    bool isDomainBlocked(const char* domain, uint64_t domainHash);

    // Allowlist & Blacklist updates
    void updateAllowlist(const String& content);
    void updateBlacklist(const String& content);

    // Settings
    void setBlockSubdomains(bool enable) { _blockSubdomains.store(enable, std::memory_order_relaxed); }
    bool getBlockSubdomains() const { return _blockSubdomains.load(std::memory_order_relaxed); }

    // Pause management
    void pauseBlocking(uint32_t durationSec);
    void resumeBlocking();
    bool isPaused() const;
    uint32_t getPauseRemainingSec() const;

    // Portal Login Bypass (temporary 5-min ad-block & DNS bypass for captive portals)
    void startPortalLogin(uint32_t durationSec = 300);
    void endPortalLogin();
    bool isPortalLoginActive() const;
    uint32_t getPortalLoginRemainingSec() const;

    // Refresh & download operations
    // Starts a download + rebuild in a background task on Core 0; false if one is already running
    bool requestRefresh();
    void loopWorker(); // Called in background on Core 1 (loopTask)

    // Status queries
    size_t getBlocklistCount() const { return _count.load(std::memory_order_relaxed); }
    uint32_t getLastUpdatedTime() const { return _lastUpdatedTimestamp.load(std::memory_order_relaxed); }
    bool isUpdating() const { return _isUpdating.load(std::memory_order_relaxed); }
    bool getLastDownloadSucceeded() const { return _lastDownloadSucceeded.load(std::memory_order_relaxed); }
    bool getLastCacheSaveSucceeded() const { return _lastCacheSaveSucceeded.load(std::memory_order_relaxed); }

private:
    enum class FeedFetchStatus : uint8_t {
        OK = 0,
        NOT_MODIFIED,
        FAILED
    };

    BlocklistManager();
    ~BlocklistManager();

    // Downloaded list in PSRAM
    uint64_t* _hashes = nullptr;
    std::atomic<size_t> _count{0};
    size_t _capacity = 0;
    std::atomic<uint32_t> _lastUpdatedTimestamp{0};
    mutable SemaphoreHandle_t _swapMutex;

    // Allowlist and Custom Blacklist
    std::vector<uint64_t> _allowlistHashes;
    std::vector<uint64_t> _blacklistHashes;
    SemaphoreHandle_t _listsMutex;

    // Toggles & Timers
    std::atomic<bool> _blockSubdomains{true};
    mutable portMUX_TYPE _timerLock = portMUX_INITIALIZER_UNLOCKED;
    uint32_t _pauseUntilMs = 0;
    uint32_t _portalLoginUntilMs = 0;
    bool _pauseActive = false;
    bool _portalLoginActive = false;
    std::atomic<uint32_t> _lastDownloadAttemptMs{0};
    std::atomic<bool> _lastDownloadSucceeded{false};
    std::atomic<bool> _lastCacheSaveSucceeded{true};
    std::atomic<bool> _pendingBootAgeCheck{false};
    std::atomic<bool> _isUpdating{false};
    uint32_t _wifiConnectedSinceMs = 0;

    static void refreshTaskEntry(void* param);
    bool downloadAndApplyLists(); // runs inside the refresh task

    // Helper methods
    FeedFetchStatus fetchUrl(const char* url, uint64_t*& list, size_t& count, size_t& capacity,
                             bool useConditional, String& etag, String& lastModified, String& outError);
    static void parseDomainLists(const String& text, std::vector<uint64_t>& outHashes);
};
