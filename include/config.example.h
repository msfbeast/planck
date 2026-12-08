#pragma once
#include <Arduino.h>

// =============================================================================
// Wi-Fi Configuration
// =============================================================================
#define WIFI_SSID             "Your_WiFi_SSID"
#define WIFI_PASSWORD         "Your_WiFi_Password"
#define MDNS_HOSTNAME         "planck"             // Accessible via planck.local

// Static IP Configuration (Highly recommended for router DHCP DNS configuration)
#define STATIC_IP_ENABLED     true
#define STATIC_IP             192, 168, 1, 53     // Dedicated IP for ESP32 DNS Server
#define STATIC_GATEWAY        192, 168, 1, 1      // Your home router IP
#define STATIC_SUBNET         255, 255, 255, 0    // Subnet mask
#define STATIC_DNS1           1, 1, 1, 1          // Primary DNS for ESP32 outbound HTTPS
#define STATIC_DNS2           9, 9, 9, 9          // Secondary DNS for ESP32 outbound HTTPS

// =============================================================================
// DNS Server & Upstream Resolvers
// =============================================================================
#define DNS_PORT              53
#define UPSTREAM_PRIMARY_IP   "1.1.1.1"           // Cloudflare DNS
#define UPSTREAM_FALLBACK_IP  "9.9.9.9"           // Quad9 DNS
#define UPSTREAM_PORT         53
#define UPSTREAM_TIMEOUT_MS   1500                // Failover to secondary after 1.5s
#define MAX_IN_FLIGHT_QUERIES 128                 // Asynchronous transaction slots

// Cache settings
#define DNS_CACHE_SIZE        512                 // Number of cached DNS responses in PSRAM
#define DNS_BLOCKED_TTL_SEC   60                  // TTL returned for blocked domains (seconds)

// =============================================================================
// Blocklist Sources & Refresh Settings
// =============================================================================
// Blocklists to download and merge (hosts format or one domain per line).
// Each entry also blocks its subdomains when DEFAULT_BLOCK_SUBDOMAINS is on, so wildcard-style
// lists such as HaGeZi's cover far more than their line count. The defaults overlap little:
// together ~300k unique domains (~2.5 MB of PSRAM, cached in flash after each download).
// Separate mirrors with '|': they're tried in order. jsDelivr serves the same GitHub files from a
// global CDN and is reachable on networks where raw.githubusercontent.com isn't.
[[maybe_unused]] static const char* BLOCKLIST_URLS[] = {
    // ~78k: ads + malware (StevenBlack unified hosts)
    "https://cdn.jsdelivr.net/gh/StevenBlack/hosts@master/hosts"
    "|https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    // ~212k: HaGeZi Multi PRO (for fewer false positives use multi-onlydomains.txt, Multi NORMAL)
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt"
    "|https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
};
#define BLOCKLIST_URL_COUNT   (sizeof(BLOCKLIST_URLS) / sizeof(BLOCKLIST_URLS[0]))

#define BLOCKLIST_REFRESH_INTERVAL_MS (24UL * 60UL * 60UL * 1000UL) // 24 hours
#define BLOCKLIST_RETRY_INTERVAL_MS   (10UL * 60UL * 1000UL)        // 10 minutes on failure
#define BLOCKLIST_TRANSFER_TIMEOUT_MS (90UL * 1000UL)               // 90s per-source download deadline

// Default Blocking Options
#define DEFAULT_BLOCK_SUBDOMAINS true             // Pi-hole style: blocking example.com also blocks sub.example.com

// =============================================================================
// Hardware & Pinout (Seeed Studio XIAO ESP32S3 / Sense)
// =============================================================================
#define USER_LED_PIN          21                  // XIAO ESP32S3 onboard LED (Active LOW)
#define DEFAULT_LED_BLINK     true                // Blink LED briefly on blocked queries
#define LED_PULSE_DURATION_MS 30                  // Duration of blink in ms

// SD Card Pins for Seeed Studio XIAO ESP32S3 Sense expansion board
#define SD_CS_PIN             21                  // Shared with LED (standard on XIAO Sense)
#define SD_SCK_PIN            7
#define SD_MISO_PIN           8
#define SD_MOSI_PIN           9

// =============================================================================
// Web Dashboard & Administration
// =============================================================================
#define WEB_SERVER_PORT       80
#define ADMIN_PASSWORD        "admin123"          // Password for web actions (pause, reload, edit lists)
#define RECENT_LOG_CAPACITY   2000                // PSRAM rolling log buffer for top 10 analytics

// =============================================================================
// Operating Modes & Pocket Travel Hotspot
// =============================================================================
enum OperatingMode : uint8_t {
    MODE_HOME = 0,    // Standard Home DNS Server (STA with static or DHCP IP)
    MODE_TRAVEL = 1   // Pocket Travel Hotspot (AP+STA with NAPT & local DNS)
};

#define DEFAULT_OPERATING_MODE   MODE_HOME

// Pocket Travel AP Configuration
#define TRAVEL_AP_SSID           "Planck"
#define TRAVEL_AP_PASSWORD       "Planck123"        // WPA2 passphrase (min 8 chars)
#define TRAVEL_AP_CHANNEL        6
#define TRAVEL_AP_MAX_CLIENTS    8
#define TRAVEL_AP_IP             192, 168, 4, 1
#define TRAVEL_AP_SUBNET         255, 255, 255, 0
#define TRAVEL_AP_LEASE_START    192, 168, 4, 2
#define MAX_SAVED_TRAVEL_NETWORKS 5

// Hotel Captive Portal Detection & Login Bypass
#define CAPTIVE_PORTAL_CHECK_URL "http://connectivitycheck.gstatic.com/generate_204"
#define PORTAL_LOGIN_BYPASS_SEC  300                // 5 minutes temporary ad-block bypass

// Hardware BOOT Button (GPIO 0 on Seeed XIAO ESP32S3)
#define BOOT_BUTTON_PIN          0                  // Active LOW with internal pull-up
#define BUTTON_MODE_TOGGLE_MS    3000               // Hold 3s to toggle Home <-> Travel mode
#define BUTTON_FACTORY_RESET_MS  10000              // Hold 10s to reset Wi-Fi & saved networks

// Battery Monitoring (LiPo on XIAO BAT solder pads)
#define BATTERY_MONITOR_ENABLED  true
#define BATTERY_ADC_PIN          1                  // A0 (GPIO 1)
#define BATTERY_DIVIDER_RATIO    2.0f               // 2x divider (e.g. 100k + 100k)
#define BATTERY_MIN_V            3.20f              // 0% capacity (volts)
#define BATTERY_MAX_V            4.20f              // 100% capacity (volts)
#define BATTERY_CALIBRATION_FACTOR 1.0f             // Divider trim multiplier (e.g. 0.98 - 1.02)

// Hardware Watchdog
#define WATCHDOG_TIMEOUT_MS   20000               // 20s hardware watchdog timeout
