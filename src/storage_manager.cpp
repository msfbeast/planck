#include "storage_manager.h"
#include "config.h"
#include "validation_utils.h"
#include <ArduinoJson.h>
#include <esp_heap_caps.h>
#include <esp_task_wdt.h>
#include <time.h>

static const char* CACHE_PATH = "/blocklist.bin";
static const char* CACHE_TMP_PATH = "/blocklist.bin.tmp";
static const char* ALLOWLIST_PATH = "/allowlist.txt";
static const char* BLACKLIST_PATH = "/blacklist.txt";
static const char* SETTINGS_PATH = "/settings.json";
static const char* TRAVEL_NETWORKS_PATH = "/travel_networks.json";
static const char* CUSTOM_DNS_PATH = "/custom_dns.json";
static const char* DEVICE_NAMES_PATH = "/device_names.json";
static const char* FEEDS_PATH = "/feeds.json";
static const char* STATS_PATH = "/stats.json";
static const char* STATS_TMP_PATH = "/stats.json.tmp";

static const size_t MAX_DEVICE_NAMES = 64;
static const size_t MAX_CUSTOM_DNS_RECORDS = 128;
static const size_t MAX_BLOCKLIST_FEEDS = 16;
static const size_t MAX_CACHE_DOMAIN_COUNT = 600000;
static const size_t LITTLEFS_FREE_MARGIN_BYTES = 64UL * 1024UL;

static bool atomicRename(FS& fs, const char* tmpPath, const char* targetPath, bool allowTargetRemove) {
    if (fs.rename(tmpPath, targetPath)) {
        return true;
    }
    // FatFS (SD) fails rename() if destination already exists; LittleFS overwrites atomically
    if (allowTargetRemove && fs.exists(targetPath)) {
        if (fs.remove(targetPath) && fs.rename(tmpPath, targetPath)) {
            return true;
        }
    }
    fs.remove(tmpPath);
    return false;
}

static bool atomicWriteBytes(FS& fs, const char* path, const uint8_t* data, size_t len) {
    String tmpPath = String(path) + ".tmp";
    File f = fs.open(tmpPath.c_str(), FILE_WRITE);
    if (!f) {
        return false;
    }

    size_t written = 0;
    bool ok = true;
    while (written < len) {
        size_t n = f.write(data + written, len - written);
        if (n == 0) {
            ok = false;
            break;
        }
        written += n;
    }

    f.flush();
    size_t actualSize = f.size();
    f.close();

    if (!ok || written != len || actualSize != len) {
        fs.remove(tmpPath.c_str());
        return false;
    }

    return atomicRename(fs, tmpPath.c_str(), path, false);
}

static void cleanupTempFiles(FS& fs) {
    static const char* const TMP_PATHS[] = {
        "/blocklist.bin.tmp",
        "/allowlist.txt.tmp",
        "/blacklist.txt.tmp",
        "/settings.json.tmp",
        "/travel_networks.json.tmp",
        "/custom_dns.json.tmp",
        "/device_names.json.tmp",
        "/feeds.json.tmp",
        "/stats.json.tmp"
    };
    for (const char* p : TMP_PATHS) {
        if (fs.exists(p)) {
            fs.remove(p);
        }
    }
}

static bool isValidCustomDnsDomain(const String& domain) {
    return isValidDomainNameStr(domain.c_str());
}

// Fast (<25 ms) SPI CMD0 presence probe before calling Arduino's SD.begin().
// Without a card (or on plain XIAO ESP32S3 where MISO floats LOW), each SD.begin()
// blocks ~1.4 s inside sd_diskio's 500 ms sdWait() loops across 3 SPI speeds (~4.2 s).
static bool probeSdCardSpi(SPIClass& spi) {
    pinMode(SD_CS_PIN, OUTPUT);
    digitalWrite(SD_CS_PIN, HIGH);
    spi.beginTransaction(SPISettings(400000UL, MSBFIRST, SPI_MODE0));

    for (int i = 0; i < 20; ++i) {
        spi.transfer(0xFF);
    }

    bool cardReady = false;
    static const uint8_t CMD0[6] = { 0x40, 0x00, 0x00, 0x00, 0x00, 0x95 };
    for (int attempt = 0; attempt < 2 && !cardReady; ++attempt) {
        digitalWrite(SD_CS_PIN, LOW);
        uint32_t waitStart = millis();
        uint8_t busByte = spi.transfer(0xFF);
        while (busByte == 0x00 && (millis() - waitStart) < 10) {
            busByte = spi.transfer(0xFF);
        }
        if (busByte != 0x00) {
            for (size_t i = 0; i < sizeof(CMD0); ++i) {
                spi.transfer(CMD0[i]);
            }
            for (int r = 0; r < 9; ++r) {
                uint8_t tok = spi.transfer(0xFF);
                if ((tok & 0x80) == 0) {
                    if (tok == 0x01) {
                        cardReady = true;
                    }
                    break;
                }
            }
        }
        digitalWrite(SD_CS_PIN, HIGH);
        spi.transfer(0xFF);
        if (!cardReady && attempt == 0) {
            delay(5);
        }
    }

    spi.endTransaction();
    return cardReady;
}

StorageManager& StorageManager::instance() {
    static StorageManager inst;
    return inst;
}

StorageManager::StorageManager() : _spiBus(FSPI) {
    _customRecordsMutex = xSemaphoreCreateMutex();
    _cacheMutex = xSemaphoreCreateMutex();
    _fsMutex = xSemaphoreCreateMutex();
}

bool StorageManager::begin() {
    Serial.println("[Storage] Initializing LittleFS...");
    // Try mounting without formatting first (with a brief retry) so transient mount errors
    // do not wipe user configuration, credentials, or lists.
    bool lfsMounted = LittleFS.begin(false);
    if (!lfsMounted) {
        delay(50);
        lfsMounted = LittleFS.begin(false);
    }
    if (!lfsMounted) {
        Serial.println("[Storage] LittleFS unformatted or corrupted; formatting...");
        lfsMounted = LittleFS.begin(true);
    }

    if (!lfsMounted) {
        Serial.println("[Storage] LittleFS Mount Failed!");
    } else {
        cleanupTempFiles(LittleFS);
        Serial.printf("[Storage] LittleFS Mounted: Total %u KB, Used %u KB\n",
                      (unsigned int)(LittleFS.totalBytes() / 1024),
                      (unsigned int)(LittleFS.usedBytes() / 1024));
    }

    Serial.println("[Storage] Checking MicroSD Card on XIAO Sense (CS: 21, SCK: 7, MISO: 8, MOSI: 9)...");
    _spiBus.begin(SD_SCK_PIN, SD_MISO_PIN, SD_MOSI_PIN, SD_CS_PIN);

    if (probeSdCardSpi(_spiBus)) {
        // Attempt SD mount at 20 MHz, then fall back to 10 MHz and 4 MHz for marginal cards
        static const uint32_t SD_SPI_FREQS[] = { 20000000UL, 10000000UL, 4000000UL };
        for (uint32_t freq : SD_SPI_FREQS) {
            if (SD.begin(SD_CS_PIN, _spiBus, freq)) {
                uint8_t cardType = SD.cardType();
                if (cardType != CARD_NONE) {
                    _sdAvailable = true;
                    uint64_t cardSize = SD.cardSize() / (1024 * 1024);
                    Serial.printf("[Storage] MicroSD Card Mounted at %u MHz! Type: %d, Size: %llu MB\n",
                                  (unsigned int)(freq / 1000000UL), cardType, cardSize);
                    if (SD.exists(CACHE_TMP_PATH)) {
                        SD.remove(CACHE_TMP_PATH);
                    }
                    break;
                }
                SD.end();
            } else {
                SD.end();
            }
        }
    }

    if (!_sdAvailable) {
        _spiBus.end();
        Serial.println("[Storage] MicroSD Card not detected or failed to mount. Using LittleFS for cache.");
        // Ensure CS pin (User LED) is released HIGH
        pinMode(USER_LED_PIN, OUTPUT);
        digitalWrite(USER_LED_PIN, HIGH);
    }

    loadCustomDnsRecords(_customRecordsCache);
    Serial.printf("[Storage] Loaded %u local custom DNS records.\n", (unsigned int)_customRecordsCache.size());

    // Ensure /feeds.json is seeded with defaults on first boot
    std::vector<BlocklistFeed> feeds;
    loadFeeds(feeds);
    Serial.printf("[Storage] Loaded %u blocklist feed definitions.\n", (unsigned int)feeds.size());

    return lfsMounted;
}

FS& StorageManager::getCacheFS() {
    if (_sdAvailable) {
        return SD;
    }
    return LittleFS;
}

// Saving or loading a 2+ MB blocklist cache takes longer than the 20 s task watchdog, so the
// loops feed it per chunk. Only subscribed tasks may reset it (the boot-time load isn't yet),
// and a 1-tick delay lets the idle task run as well.
static void feedWatchdog() {
    if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
    vTaskDelay(1);
}

static const size_t CACHE_CHUNK_SIZE = 32768;

uint32_t StorageManager::calculateCRC32(const uint8_t* data, size_t length, uint32_t prevCrc) {
    uint32_t crc = ~prevCrc;
    while (length--) {
        crc ^= *data++;
        for (int k = 0; k < 8; k++) {
            crc = (crc >> 1) ^ (0xEDB88320 & (-(crc & 1)));
        }
    }
    return ~crc;
}

// Called with _fsMutex held
bool StorageManager::writeBlocklistCacheToFS(FS& fs, const BlocklistCacheHeader& header,
                                             const uint64_t* hashes, size_t count,
                                             bool allowTargetRemove, bool isLittleFs) {
    BlocklistCacheHeader existingHdr = {};
    if (readCacheHeader(fs, existingHdr) &&
        existingHdr.count == header.count &&
        existingHdr.crc32 == header.crc32) {
        Serial.printf("[Storage] Blocklist cache on %s unchanged (CRC32 0x%08lX, %u entries); skipping flash write.\n",
                      isLittleFs ? "LittleFS" : "SD",
                      static_cast<unsigned long>(header.crc32),
                      (unsigned int)count);
        return true;
    }

    const size_t totalBytes = count * sizeof(uint64_t);
    const size_t expectedSize = sizeof(header) + totalBytes;

    if (isLittleFs) {
        if (fs.exists(CACHE_TMP_PATH)) {
            fs.remove(CACHE_TMP_PATH);
        }
        size_t totalLfs = LittleFS.totalBytes();
        size_t usedLfs = LittleFS.usedBytes();
        size_t freeLfs = (totalLfs > usedLfs) ? (totalLfs - usedLfs) : 0;
        if (freeLfs < expectedSize + LITTLEFS_FREE_MARGIN_BYTES && fs.exists(CACHE_PATH)) {
            Serial.printf("[Storage] LittleFS free (%u KB) < needed+64KB (%u KB); unlinking old %s after PSRAM rebuild.\n",
                          (unsigned int)(freeLfs / 1024),
                          (unsigned int)((expectedSize + LITTLEFS_FREE_MARGIN_BYTES) / 1024),
                          CACHE_PATH);
            fs.remove(CACHE_PATH);
        }
    }

    auto attemptWrite = [&]() -> bool {
        File f = fs.open(CACHE_TMP_PATH, FILE_WRITE);
        if (!f) {
            Serial.printf("[Storage] Failed to open %s on %s for writing!\n",
                          CACHE_TMP_PATH, isLittleFs ? "LittleFS" : "SD");
            return false;
        }

        if (f.write(reinterpret_cast<const uint8_t*>(&header), sizeof(header)) != sizeof(header)) {
            Serial.println("[Storage] Failed to write cache header!");
            f.close();
            fs.remove(CACHE_TMP_PATH);
            return false;
        }

        const uint8_t* bytePtr = reinterpret_cast<const uint8_t*>(hashes);
        size_t written = 0;

        while (written < totalBytes) {
            size_t toWrite = (totalBytes - written > CACHE_CHUNK_SIZE) ? CACHE_CHUNK_SIZE : (totalBytes - written);
            size_t n = f.write(bytePtr + written, toWrite);
            if (n != toWrite) {
                Serial.printf("[Storage] Cache write error at %u/%u bytes\n",
                              (unsigned int)written, (unsigned int)totalBytes);
                f.close();
                fs.remove(CACHE_TMP_PATH);
                return false;
            }
            written += n;
            feedWatchdog();
        }

        f.flush();
        size_t actualSize = f.size();
        f.close();

        if (actualSize != expectedSize) {
            Serial.printf("[Storage] Cache size mismatch after flush (%u != %u)\n",
                          (unsigned int)actualSize, (unsigned int)expectedSize);
            fs.remove(CACHE_TMP_PATH);
            return false;
        }

        if (!atomicRename(fs, CACHE_TMP_PATH, CACHE_PATH, allowTargetRemove)) {
            Serial.println("[Storage] Failed to rename temporary blocklist cache!");
            return false;
        }
        return true;
    };

    bool ok = attemptWrite();
    // If LittleFS failed mid-write/rename (e.g. metadata fragmentation) while old cache still existed,
    // unlink the old cache and retry once so 24h refreshes don't get wedged by ENOSPC.
    if (!ok && isLittleFs && fs.exists(CACHE_PATH)) {
        Serial.println("[Storage] Retrying LittleFS cache write after unlinking previous cache...");
        fs.remove(CACHE_TMP_PATH);
        fs.remove(CACHE_PATH);
        ok = attemptWrite();
    }

    if (ok) {
        Serial.printf("[Storage] Blocklist cache saved to %s (%u bytes)\n",
                      isLittleFs ? "LittleFS" : "SD", (unsigned int)expectedSize);
    }
    return ok;
}

bool StorageManager::saveBlocklistCache(const uint64_t* hashes, size_t count, uint32_t timestamp) {
    if (!hashes || count == 0) return false;

    Serial.printf("[Storage] Saving %u hashes to cache file %s...\n", (unsigned int)count, CACHE_PATH);

    // Calculate CRC32 over the hash array before taking _fsMutex
    uint32_t crc = 0;
    const uint8_t* crcPtr = reinterpret_cast<const uint8_t*>(hashes);
    for (size_t off = 0, total = count * sizeof(uint64_t); off < total; off += CACHE_CHUNK_SIZE) {
        crc = calculateCRC32(crcPtr + off, (total - off > CACHE_CHUNK_SIZE) ? CACHE_CHUNK_SIZE : total - off, crc);
        feedWatchdog();
    }

    BlocklistCacheHeader header;
    header.magic[0] = 'D';
    header.magic[1] = 'N';
    header.magic[2] = 'S';
    header.magic[3] = 'B';
    header.version = 1;
    header.count = static_cast<uint32_t>(count);
    header.timestamp = timestamp;
    header.crc32 = crc;

    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = false;
    if (_sdAvailable) {
        ok = writeBlocklistCacheToFS(SD, header, hashes, count, true, false);
        if (!ok) {
            Serial.println("[Storage] SD cache write/rename failed; falling back to LittleFS...");
        }
    }
    if (!ok) {
        ok = writeBlocklistCacheToFS(LittleFS, header, hashes, count, false, true);
    }
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::readCacheHeader(FS& fs, BlocklistCacheHeader& outHeader) {
    if (!fs.exists(CACHE_PATH)) return false;
    File f = fs.open(CACHE_PATH, FILE_READ);
    if (!f) return false;

    size_t fileSize = f.size();
    size_t n = f.read(reinterpret_cast<uint8_t*>(&outHeader), sizeof(outHeader));
    f.close();

    if (n != sizeof(outHeader)) return false;
    if (outHeader.magic[0] != 'D' || outHeader.magic[1] != 'N' ||
        outHeader.magic[2] != 'S' || outHeader.magic[3] != 'B' ||
        outHeader.version != 1) {
        return false;
    }
    if (outHeader.count == 0 || outHeader.count > MAX_CACHE_DOMAIN_COUNT) return false;

    size_t expectedSize = sizeof(BlocklistCacheHeader) + static_cast<size_t>(outHeader.count) * sizeof(uint64_t);
    return fileSize == expectedSize;
}

bool StorageManager::readBlocklistCacheFromFS(FS& fs, uint64_t*& out_hashes, size_t& out_count, size_t& out_capacity, uint32_t& out_timestamp) {
    if (!fs.exists(CACHE_PATH)) return false;
    File f = fs.open(CACHE_PATH, FILE_READ);
    if (!f) return false;

    size_t fileSize = f.size();
    BlocklistCacheHeader header;
    if (f.read(reinterpret_cast<uint8_t*>(&header), sizeof(header)) != sizeof(header)) {
        Serial.println("[Storage] Failed to read cache header!");
        f.close();
        return false;
    }

    if (header.magic[0] != 'D' || header.magic[1] != 'N' || header.magic[2] != 'S' || header.magic[3] != 'B' || header.version != 1) {
        Serial.println("[Storage] Invalid cache magic or version!");
        f.close();
        return false;
    }

    size_t count = header.count;
    if (count == 0 || count > MAX_CACHE_DOMAIN_COUNT) {
        Serial.printf("[Storage] Corrupt cache domain count: %u\n", (unsigned int)count);
        f.close();
        return false;
    }

    size_t totalBytes = count * sizeof(uint64_t);
    if (fileSize != sizeof(header) + totalBytes) {
        Serial.println("[Storage] Cache file size mismatch!");
        f.close();
        return false;
    }

    uint64_t* hashes = static_cast<uint64_t*>(heap_caps_malloc(totalBytes, MALLOC_CAP_SPIRAM));
    if (!hashes) {
        Serial.println("[Storage] Failed to allocate PSRAM for cached blocklist!");
        f.close();
        return false;
    }

    uint8_t* bytePtr = reinterpret_cast<uint8_t*>(hashes);
    size_t bytesRead = 0;

    while (bytesRead < totalBytes) {
        size_t toRead = (totalBytes - bytesRead > CACHE_CHUNK_SIZE) ? CACHE_CHUNK_SIZE : (totalBytes - bytesRead);
        int n = f.read(bytePtr + bytesRead, toRead);
        if (n <= 0) {
            Serial.println("[Storage] Unexpected EOF while reading cache!");
            heap_caps_free(hashes);
            f.close();
            return false;
        }
        bytesRead += static_cast<size_t>(n);
        feedWatchdog();
    }
    f.close();

    // Verify CRC32
    uint32_t computedCrc = 0;
    for (size_t off = 0; off < totalBytes; off += CACHE_CHUNK_SIZE) {
        computedCrc = calculateCRC32(reinterpret_cast<const uint8_t*>(hashes) + off,
                                     (totalBytes - off > CACHE_CHUNK_SIZE) ? CACHE_CHUNK_SIZE : totalBytes - off, computedCrc);
        feedWatchdog();
    }
    if (computedCrc != header.crc32) {
        Serial.printf("[Storage] Cache CRC32 mismatch! Expected 0x%08lX, got 0x%08lX\n",
                      static_cast<unsigned long>(header.crc32),
                      static_cast<unsigned long>(computedCrc));
        heap_caps_free(hashes);
        return false;
    }

    out_hashes = hashes;
    out_count = count;
    out_capacity = count;
    out_timestamp = header.timestamp;
    Serial.printf("[Storage] Loaded %u domains from cache in PSRAM (timestamp: %u)\n",
                  (unsigned int)count, static_cast<unsigned int>(header.timestamp));
    return true;
}

bool StorageManager::loadBlocklistCache(uint64_t*& out_hashes, size_t& out_count, size_t& out_capacity, uint32_t& out_timestamp) {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    BlocklistCacheHeader sdHdr = {};
    BlocklistCacheHeader lfsHdr = {};
    bool sdOk = _sdAvailable && readCacheHeader(SD, sdHdr);
    bool lfsOk = readCacheHeader(LittleFS, lfsHdr);

    FS* order[2] = {nullptr, nullptr};
    if (sdOk && lfsOk) {
        if (lfsHdr.timestamp > sdHdr.timestamp) {
            order[0] = &LittleFS;
            order[1] = &SD;
        } else {
            order[0] = &SD;
            order[1] = &LittleFS;
        }
    } else if (sdOk) {
        order[0] = &SD;
    } else if (lfsOk) {
        order[0] = &LittleFS;
    } else {
        xSemaphoreGive(_fsMutex);
        Serial.println("[Storage] No valid blocklist cache found.");
        return false;
    }

    bool ok = false;
    for (FS* candidate : order) {
        if (!candidate) continue;
        if (readBlocklistCacheFromFS(*candidate, out_hashes, out_count, out_capacity, out_timestamp)) {
            ok = true;
            break;
        }
        Serial.printf("[Storage] Cache read failed on %s; checking fallback...\n",
                      (candidate == &SD) ? "SD" : "LittleFS");
    }
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::hasBlocklistCache() const {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool exists = (_sdAvailable && SD.exists(CACHE_PATH)) || LittleFS.exists(CACHE_PATH);
    xSemaphoreGive(_fsMutex);
    return exists;
}

bool StorageManager::clearBlocklistCache() {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = true;
    if (_sdAvailable) {
        if (SD.exists(CACHE_TMP_PATH)) SD.remove(CACHE_TMP_PATH);
        if (SD.exists(CACHE_PATH)) ok = SD.remove(CACHE_PATH) && ok;
    }
    if (LittleFS.exists(CACHE_TMP_PATH)) LittleFS.remove(CACHE_TMP_PATH);
    if (LittleFS.exists(CACHE_PATH)) ok = LittleFS.remove(CACHE_PATH) && ok;
    xSemaphoreGive(_fsMutex);
    return ok;
}

String StorageManager::loadAllowlist() {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    String content = "";
    if (LittleFS.exists(ALLOWLIST_PATH)) {
        File f = LittleFS.open(ALLOWLIST_PATH, FILE_READ);
        if (f) {
            content = f.readString();
            f.close();
        }
    }
    xSemaphoreGive(_fsMutex);
    return content;
}

bool StorageManager::saveAllowlist(const String& content) {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = atomicWriteBytes(LittleFS, ALLOWLIST_PATH,
                               reinterpret_cast<const uint8_t*>(content.c_str()),
                               content.length());
    xSemaphoreGive(_fsMutex);
    return ok;
}

String StorageManager::loadBlacklist() {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    String content = "";
    if (LittleFS.exists(BLACKLIST_PATH)) {
        File f = LittleFS.open(BLACKLIST_PATH, FILE_READ);
        if (f) {
            content = f.readString();
            f.close();
        }
    }
    xSemaphoreGive(_fsMutex);
    return content;
}

bool StorageManager::saveBlacklist(const String& content) {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = atomicWriteBytes(LittleFS, BLACKLIST_PATH,
                               reinterpret_cast<const uint8_t*>(content.c_str()),
                               content.length());
    xSemaphoreGive(_fsMutex);
    return ok;
}

// Returns false (leaving `settings` alone) when there's no settings file yet or it can't be read
bool StorageManager::loadSettings(SystemSettings& settings) {
    xSemaphoreTake(_cacheMutex, portMAX_DELAY);
    if (!_settingsCached) {
        SystemSettings fresh;
        xSemaphoreTake(_fsMutex, portMAX_DELAY);
        bool readOk = readSettingsFile(fresh);
        xSemaphoreGive(_fsMutex);
        if (readOk) {
            _settingsCache = fresh;
            _settingsCached = true;
        }
    }
    bool ok = _settingsCached;
    if (ok) settings = _settingsCache;
    xSemaphoreGive(_cacheMutex);
    return ok;
}

// Called with _fsMutex held
bool StorageManager::readSettingsFile(SystemSettings& settings) {
    if (!LittleFS.exists(SETTINGS_PATH)) {
        return false;
    }
    File f = LittleFS.open(SETTINGS_PATH, FILE_READ);
    if (!f) return false;

    JsonDocument doc;
    DeserializationError err = deserializeJson(doc, f);
    f.close();
    if (err) {
        Serial.println("[Storage] Failed to parse settings JSON!");
        return false;
    }

    if (!doc["block_subdomains"].isNull()) settings.block_subdomains = doc["block_subdomains"];
    if (!doc["led_blink"].isNull()) settings.led_blink = doc["led_blink"];
    if (!doc["operating_mode"].isNull()) settings.operating_mode = doc["operating_mode"].as<uint8_t>();
    if (!doc["low_power_mode"].isNull()) settings.low_power_mode = doc["low_power_mode"].as<bool>();
    if (!doc["encrypted_dns"].isNull()) settings.encrypted_dns = doc["encrypted_dns"].as<bool>();
    if (!doc["admin_password"].isNull()) settings.admin_password = doc["admin_password"].as<String>();
    if (!doc["upstream_primary"].isNull()) settings.upstream_primary = doc["upstream_primary"].as<String>();
    if (!doc["upstream_fallback"].isNull()) settings.upstream_fallback = doc["upstream_fallback"].as<String>();
    if (!doc["travel_ap_ssid"].isNull()) settings.travel_ap_ssid = doc["travel_ap_ssid"].as<String>();
    if (!doc["travel_ap_password"].isNull()) settings.travel_ap_password = doc["travel_ap_password"].as<String>();
    if (!doc["home_ssid"].isNull()) settings.home_ssid = doc["home_ssid"].as<String>();
    if (!doc["home_password"].isNull()) settings.home_password = doc["home_password"].as<String>();
    if (!doc["home_static_ip"].isNull()) settings.home_static_ip = doc["home_static_ip"].as<String>();
    if (!doc["home_gateway"].isNull()) settings.home_gateway = doc["home_gateway"].as<String>();
    if (!doc["home_subnet"].isNull()) settings.home_subnet = doc["home_subnet"].as<String>();

    return true;
}

bool StorageManager::saveSettings(const SystemSettings& settings) {
    JsonDocument doc;
    doc["block_subdomains"] = settings.block_subdomains;
    doc["led_blink"] = settings.led_blink;
    doc["operating_mode"] = settings.operating_mode;
    doc["low_power_mode"] = settings.low_power_mode;
    doc["encrypted_dns"] = settings.encrypted_dns;
    doc["admin_password"] = settings.admin_password;
    doc["upstream_primary"] = settings.upstream_primary;
    doc["upstream_fallback"] = settings.upstream_fallback;
    doc["travel_ap_ssid"] = settings.travel_ap_ssid;
    doc["travel_ap_password"] = settings.travel_ap_password;
    doc["home_ssid"] = settings.home_ssid;
    doc["home_password"] = settings.home_password;
    doc["home_static_ip"] = settings.home_static_ip;
    doc["home_gateway"] = settings.home_gateway;
    doc["home_subnet"] = settings.home_subnet;

    String json;
    serializeJson(doc, json);

    xSemaphoreTake(_cacheMutex, portMAX_DELAY);
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = json.length() > 0 &&
              atomicWriteBytes(LittleFS, SETTINGS_PATH,
                               reinterpret_cast<const uint8_t*>(json.c_str()),
                               json.length());
    xSemaphoreGive(_fsMutex);
    // On failure the file may hold anything, so the next load reads it again
    _settingsCached = ok;
    if (ok) _settingsCache = settings;
    xSemaphoreGive(_cacheMutex);
    return ok;
}

bool StorageManager::loadTravelNetworksLocked(std::vector<UpstreamNetwork>& outList) {
    outList.clear();
    if (!LittleFS.exists(TRAVEL_NETWORKS_PATH)) {
        return false;
    }
    File f = LittleFS.open(TRAVEL_NETWORKS_PATH, FILE_READ);
    if (!f) {
        return false;
    }

    JsonDocument doc;
    DeserializationError err = deserializeJson(doc, f);
    f.close();
    if (err || !doc.is<JsonArray>()) {
        return false;
    }

    for (JsonObject obj : doc.as<JsonArray>()) {
        if (!obj["ssid"].isNull()) {
            UpstreamNetwork net;
            net.ssid = obj["ssid"].as<String>();
            net.password = obj["password"].isNull() ? "" : obj["password"].as<String>();
            net.last_connected = obj["last_connected"].isNull() ? 0 : obj["last_connected"].as<uint32_t>();
            outList.push_back(net);
        }
    }
    return true;
}

bool StorageManager::saveTravelNetworksLocked(const std::vector<UpstreamNetwork>& list) {
    JsonDocument doc;
    JsonArray arr = doc.to<JsonArray>();

    for (const auto& net : list) {
        JsonObject obj = arr.add<JsonObject>();
        obj["ssid"] = net.ssid;
        obj["password"] = net.password;
        obj["last_connected"] = net.last_connected;
    }

    String json;
    serializeJson(doc, json);
    if (json.length() == 0) return false;

    return atomicWriteBytes(LittleFS, TRAVEL_NETWORKS_PATH,
                            reinterpret_cast<const uint8_t*>(json.c_str()),
                            json.length());
}

bool StorageManager::loadTravelNetworks(std::vector<UpstreamNetwork>& outList) {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = loadTravelNetworksLocked(outList);
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::saveTravelNetworks(const std::vector<UpstreamNetwork>& list) {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = saveTravelNetworksLocked(list);
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::addOrUpdateTravelNetwork(const String& ssid, const String& password) {
    if (ssid.length() == 0 || ssid.length() > 32) return false;

    time_t rawNow = time(nullptr);
    uint32_t nowEpoch = (rawNow > 1700000000) ? static_cast<uint32_t>(rawNow) : 0;

    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    std::vector<UpstreamNetwork> list;
    loadTravelNetworksLocked(list);

    // Update if exists (802.11 SSIDs are case-sensitive)
    bool found = false;
    for (auto& net : list) {
        if (net.ssid.equals(ssid)) {
            net.password = password;
            if (nowEpoch > 0 || net.last_connected < 1700000000UL) {
                net.last_connected = nowEpoch;
            }
            found = true;
            break;
        }
    }

    if (!found) {
        // Enforce max 5 networks limit (evict oldest if full)
        if (list.size() >= MAX_SAVED_TRAVEL_NETWORKS) {
            size_t oldestIdx = 0;
            uint32_t minTime = list[0].last_connected;
            for (size_t i = 1; i < list.size(); i++) {
                if (list[i].last_connected < minTime) {
                    minTime = list[i].last_connected;
                    oldestIdx = i;
                }
            }
            list.erase(list.begin() + oldestIdx);
        }

        UpstreamNetwork newNet;
        newNet.ssid = ssid;
        newNet.password = password;
        newNet.last_connected = nowEpoch;
        list.push_back(newNet);
    }

    bool ok = saveTravelNetworksLocked(list);
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::updateTravelNetworkTimestamp(const String& ssid, uint32_t epoch) {
    if (ssid.length() == 0 || ssid.length() > 32 || epoch <= 1700000000UL) return false;

    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    std::vector<UpstreamNetwork> list;
    bool ok = false;
    if (loadTravelNetworksLocked(list)) {
        for (auto& net : list) {
            if (net.ssid.equals(ssid)) {
                if (net.last_connected < epoch) {
                    net.last_connected = epoch;
                    ok = saveTravelNetworksLocked(list);
                } else {
                    ok = true;
                }
                break;
            }
        }
    }
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::removeTravelNetwork(const String& ssid) {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    std::vector<UpstreamNetwork> list;
    loadTravelNetworksLocked(list);
    bool ok = false;
    for (auto it = list.begin(); it != list.end(); ++it) {
        if (it->ssid.equals(ssid)) {
            list.erase(it);
            ok = saveTravelNetworksLocked(list);
            break;
        }
    }
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::clearTravelNetworks() {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = true;
    if (LittleFS.exists(TRAVEL_NETWORKS_PATH)) {
        ok = LittleFS.remove(TRAVEL_NETWORKS_PATH);
    }
    xSemaphoreGive(_fsMutex);
    return ok;
}

void StorageManager::seedDefaultFeeds(std::vector<BlocklistFeed>& outList) {
    outList.clear();
    for (size_t i = 0; i < BLOCKLIST_URL_COUNT && i < MAX_BLOCKLIST_FEEDS; ++i) {
        BlocklistFeed feed;
        String urlStr = BLOCKLIST_URLS[i];
        if (urlStr.indexOf("StevenBlack") >= 0) {
            feed.name = "StevenBlack Hosts";
        } else if (urlStr.indexOf("hagezi") >= 0) {
            feed.name = "HaGeZi Multi PRO";
        } else {
            feed.name = "Default Feed " + String(static_cast<unsigned int>(i + 1));
        }
        feed.url = urlStr;
        feed.enabled = true;
        outList.push_back(feed);
    }
}

bool StorageManager::loadFeedsLocked(std::vector<BlocklistFeed>& outList) {
    outList.clear();
    if (!LittleFS.exists(FEEDS_PATH)) {
        seedDefaultFeeds(outList);
        saveFeedsLocked(outList);
        return true;
    }

    File f = LittleFS.open(FEEDS_PATH, FILE_READ);
    if (!f) {
        seedDefaultFeeds(outList);
        return false;
    }

    JsonDocument doc;
    DeserializationError err = deserializeJson(doc, f);
    f.close();
    if (err || !doc.is<JsonArray>()) {
        seedDefaultFeeds(outList);
        saveFeedsLocked(outList);
        return true;
    }

    for (JsonObject obj : doc.as<JsonArray>()) {
        if (outList.size() >= MAX_BLOCKLIST_FEEDS) break;
        String url = obj["url"].isNull() ? "" : obj["url"].as<String>();
        url.trim();
        if (url.length() == 0) continue;

        BlocklistFeed feed;
        feed.url = url;
        feed.name = obj["name"].isNull() ? "" : obj["name"].as<String>();
        feed.enabled = obj["enabled"].isNull() ? true : obj["enabled"].as<bool>();
        feed.last_count = obj["last_count"].isNull() ? 0 : obj["last_count"].as<uint32_t>();
        feed.last_updated = obj["last_updated"].isNull() ? 0 : obj["last_updated"].as<uint32_t>();
        feed.last_error = obj["last_error"].isNull() ? "" : obj["last_error"].as<String>();
        feed.etag = obj["etag"].isNull() ? "" : obj["etag"].as<String>();
        feed.last_modified = obj["last_modified"].isNull() ? "" : obj["last_modified"].as<String>();
        feed.etag_url = obj["etag_url"].isNull() ? "" : obj["etag_url"].as<String>();
        outList.push_back(feed);
    }
    return true;
}

bool StorageManager::saveFeedsLocked(const std::vector<BlocklistFeed>& list) {
    JsonDocument doc;
    JsonArray arr = doc.to<JsonArray>();

    size_t count = 0;
    for (const auto& feed : list) {
        if (count >= MAX_BLOCKLIST_FEEDS) break;
        if (feed.url.length() == 0) continue;
        JsonObject obj = arr.add<JsonObject>();
        obj["name"] = feed.name;
        obj["url"] = feed.url;
        obj["enabled"] = feed.enabled;
        obj["last_count"] = feed.last_count;
        obj["last_updated"] = feed.last_updated;
        obj["last_error"] = feed.last_error;
        obj["etag"] = feed.etag;
        obj["last_modified"] = feed.last_modified;
        obj["etag_url"] = feed.etag_url;
        count++;
    }

    String json;
    serializeJson(doc, json);
    if (json.length() == 0) return false;

    return atomicWriteBytes(LittleFS, FEEDS_PATH,
                            reinterpret_cast<const uint8_t*>(json.c_str()),
                            json.length());
}

bool StorageManager::loadFeeds(std::vector<BlocklistFeed>& outList) {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = loadFeedsLocked(outList);
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::saveFeeds(const std::vector<BlocklistFeed>& list) {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = saveFeedsLocked(list);
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::updateFeedResults(const std::vector<BlocklistFeed>& results) {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    std::vector<BlocklistFeed> current;
    loadFeedsLocked(current);

    for (auto& cur : current) {
        for (const auto& res : results) {
            if (cur.url.equals(res.url)) {
                cur.last_count = res.last_count;
                cur.last_updated = res.last_updated;
                cur.last_error = res.last_error;
                cur.etag = res.etag;
                cur.last_modified = res.last_modified;
                cur.etag_url = res.etag_url;
                break;
            }
        }
    }

    bool ok = saveFeedsLocked(current);
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::loadCustomDnsRecordsLocked(std::vector<CustomDnsRecord>& outList) {
    outList.clear();
    if (!LittleFS.exists(CUSTOM_DNS_PATH)) {
        return false;
    }

    File f = LittleFS.open(CUSTOM_DNS_PATH, FILE_READ);
    if (!f) {
        return false;
    }

    JsonDocument doc;
    DeserializationError err = deserializeJson(doc, f);
    f.close();
    if (err || !doc.is<JsonArray>()) return false;

    JsonArray arr = doc.as<JsonArray>();
    for (JsonObject obj : arr) {
        CustomDnsRecord rec;
        rec.domain = obj["domain"].as<String>();
        rec.ip = obj["ip"].as<String>();
        if (rec.domain.length() > 0 && rec.ip.length() > 0) {
            outList.push_back(rec);
        }
    }

    if (_customRecordsMutex && xSemaphoreTake(_customRecordsMutex, portMAX_DELAY) == pdTRUE) {
        _customRecordsCache = outList;
        xSemaphoreGive(_customRecordsMutex);
    }
    return true;
}

bool StorageManager::saveCustomDnsRecordsLocked(const std::vector<CustomDnsRecord>& list) {
    JsonDocument doc;
    JsonArray arr = doc.to<JsonArray>();
    for (const auto& rec : list) {
        JsonObject obj = arr.add<JsonObject>();
        obj["domain"] = rec.domain;
        obj["ip"] = rec.ip;
    }

    String json;
    serializeJson(doc, json);
    if (json.length() == 0) return false;

    bool ok = atomicWriteBytes(LittleFS, CUSTOM_DNS_PATH,
                               reinterpret_cast<const uint8_t*>(json.c_str()),
                               json.length());

    if (ok && _customRecordsMutex && xSemaphoreTake(_customRecordsMutex, portMAX_DELAY) == pdTRUE) {
        _customRecordsCache = list;
        xSemaphoreGive(_customRecordsMutex);
    }
    return ok;
}

bool StorageManager::loadCustomDnsRecords(std::vector<CustomDnsRecord>& outList) {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = loadCustomDnsRecordsLocked(outList);
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::saveCustomDnsRecords(const std::vector<CustomDnsRecord>& list) {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = saveCustomDnsRecordsLocked(list);
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::addCustomDnsRecord(const String& domain, const String& ip) {
    String d = domain;
    d.trim();
    d.toLowerCase();
    if (d.endsWith(".")) {
        d.remove(d.length() - 1);
    }
    String i = ip;
    i.trim();

    IPAddress parsedIp;
    if (!isValidCustomDnsDomain(d) || !parsedIp.fromString(i) ||
        parsedIp.type() != IPv4 || parsedIp == IPAddress(0, 0, 0, 0)) {
        return false;
    }
    String canonicalIp = parsedIp.toString();

    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    std::vector<CustomDnsRecord> list;
    loadCustomDnsRecordsLocked(list);

    bool updated = false;
    for (auto& rec : list) {
        if (rec.domain.equalsIgnoreCase(d)) {
            rec.ip = canonicalIp;
            updated = true;
            break;
        }
    }

    if (!updated) {
        if (list.size() >= MAX_CUSTOM_DNS_RECORDS) {
            xSemaphoreGive(_fsMutex);
            return false;
        }
        CustomDnsRecord rec;
        rec.domain = d;
        rec.ip = canonicalIp;
        list.push_back(rec);
    }

    bool ok = saveCustomDnsRecordsLocked(list);
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::removeCustomDnsRecord(const String& domain) {
    String d = domain;
    d.trim();
    d.toLowerCase();
    if (d.endsWith(".")) {
        d.remove(d.length() - 1);
    }

    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    std::vector<CustomDnsRecord> list;
    loadCustomDnsRecordsLocked(list);

    bool ok = false;
    for (auto it = list.begin(); it != list.end(); ++it) {
        if (it->domain.equalsIgnoreCase(d)) {
            list.erase(it);
            ok = saveCustomDnsRecordsLocked(list);
            break;
        }
    }
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::resolveCustomRecord(const char* domain, IPAddress& outIp) {
    if (!domain || domain[0] == '\0') return false;

    if (_customRecordsMutex && xSemaphoreTake(_customRecordsMutex, pdMS_TO_TICKS(5)) == pdTRUE) {
        for (const auto& rec : _customRecordsCache) {
            if (rec.domain.equalsIgnoreCase(domain)) {
                bool ok = outIp.fromString(rec.ip);
                xSemaphoreGive(_customRecordsMutex);
                return ok;
            }
        }
        xSemaphoreGive(_customRecordsMutex);
    }
    return false;
}

// Called with _cacheMutex held (acquires _fsMutex internally if not cached).
void StorageManager::readDeviceNamesLocked() {
    if (_deviceNamesCached) return;
    _deviceNamesCache.clear();
    _deviceNamesCached = true;

    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    if (!LittleFS.exists(DEVICE_NAMES_PATH)) {
        xSemaphoreGive(_fsMutex);
        return;
    }

    File f = LittleFS.open(DEVICE_NAMES_PATH, "r");
    if (!f) {
        xSemaphoreGive(_fsMutex);
        return;
    }

    JsonDocument doc;
    DeserializationError err = deserializeJson(doc, f);
    f.close();
    xSemaphoreGive(_fsMutex);
    if (err || !doc.is<JsonArray>()) return;

    for (JsonObject obj : doc.as<JsonArray>()) {
        DeviceName dn;
        dn.ip = obj["ip"].as<String>();
        dn.name = obj["name"].as<String>();
        if (dn.ip.length() > 0 && dn.name.length() > 0) _deviceNamesCache.push_back(dn);
    }
}

bool StorageManager::loadDeviceNames(std::vector<DeviceName>& outList) {
    xSemaphoreTake(_cacheMutex, portMAX_DELAY);
    readDeviceNamesLocked();
    outList = _deviceNamesCache;
    xSemaphoreGive(_cacheMutex);
    return true;
}

bool StorageManager::setDeviceName(const String& ip, const String& name) {
    xSemaphoreTake(_cacheMutex, portMAX_DELAY);
    readDeviceNamesLocked();
    std::vector<DeviceName> list = _deviceNamesCache;

    bool found = false;
    for (auto it = list.begin(); it != list.end(); ++it) {
        if (it->ip == ip) {
            if (name.length() == 0) list.erase(it);
            else it->name = name;
            found = true;
            break;
        }
    }
    if (!found && name.length() > 0 && list.size() >= MAX_DEVICE_NAMES) {
        xSemaphoreGive(_cacheMutex);
        return false;
    }
    if (!found && name.length() > 0) list.push_back({ip, name});

    JsonDocument doc;
    JsonArray arr = doc.to<JsonArray>();
    for (const auto& dn : list) {
        JsonObject obj = arr.add<JsonObject>();
        obj["ip"] = dn.ip;
        obj["name"] = dn.name;
    }

    String json;
    serializeJson(doc, json);

    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = json.length() > 0 &&
              atomicWriteBytes(LittleFS, DEVICE_NAMES_PATH,
                               reinterpret_cast<const uint8_t*>(json.c_str()),
                               json.length());
    xSemaphoreGive(_fsMutex);

    if (ok) _deviceNamesCache = list;
    else _deviceNamesCached = false; // re-read whatever the file holds next time
    xSemaphoreGive(_cacheMutex);
    return ok;
}

bool StorageManager::loadStats(PersistedStats& outStats) {
    outStats = PersistedStats{};
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    if (!LittleFS.exists(STATS_PATH)) {
        xSemaphoreGive(_fsMutex);
        return false;
    }
    File f = LittleFS.open(STATS_PATH, "r");
    if (!f) {
        xSemaphoreGive(_fsMutex);
        return false;
    }
    JsonDocument doc;
    DeserializationError err = deserializeJson(doc, f);
    f.close();
    xSemaphoreGive(_fsMutex);
    if (err || !doc.is<JsonObject>()) {
        return false;
    }

    outStats.blocked = doc["blocked"] | 0u;
    outStats.forwarded = doc["forwarded"] | 0u;
    outStats.cache_hits = doc["cache_hits"] | 0u;
    outStats.local_dns = doc["local_dns"] | 0u;
    uint64_t bucketSum = static_cast<uint64_t>(outStats.blocked) +
                         static_cast<uint64_t>(outStats.forwarded) +
                         static_cast<uint64_t>(outStats.cache_hits) +
                         static_cast<uint64_t>(outStats.local_dns);
    uint32_t clampedSum = (bucketSum > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : static_cast<uint32_t>(bucketSum);
    uint32_t rawTotal = doc["total"] | 0u;
    outStats.total = (rawTotal >= clampedSum) ? rawTotal : clampedSum;
    return true;
}

bool StorageManager::saveStats(const PersistedStats& stats) {
    JsonDocument doc;
    doc["v"] = 1;
    doc["total"] = stats.total;
    doc["blocked"] = stats.blocked;
    doc["forwarded"] = stats.forwarded;
    doc["cache_hits"] = stats.cache_hits;
    doc["local_dns"] = stats.local_dns;

    String json;
    serializeJson(doc, json);

    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = json.length() > 0 &&
              atomicWriteBytes(LittleFS, STATS_PATH,
                               reinterpret_cast<const uint8_t*>(json.c_str()),
                               json.length());
    xSemaphoreGive(_fsMutex);
    return ok;
}

bool StorageManager::clearStats() {
    xSemaphoreTake(_fsMutex, portMAX_DELAY);
    bool ok = true;
    if (LittleFS.exists(STATS_TMP_PATH)) {
        LittleFS.remove(STATS_TMP_PATH);
    }
    if (LittleFS.exists(STATS_PATH)) {
        ok = LittleFS.remove(STATS_PATH);
    }
    xSemaphoreGive(_fsMutex);
    return ok;
}
