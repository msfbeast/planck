#include <Arduino.h>
#include "uptime.h"
#include "config.h"
#include "storage_manager.h"
#include "stats_manager.h"
#include "dns_cache.h"
#include "blocklist_manager.h"
#include "dot_client.h"
#include "upstream_manager.h"
#include "dns_server.h"
#include "wifi_manager.h"
#include "web_dashboard.h"
#include "battery_manager.h"
#include <esp_task_wdt.h>
#include <esp_heap_caps.h>
#include <esp_timer.h>
#include <esp_system.h>
#include <esp_ota_ops.h>
#include <esp_core_dump.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <WiFiUdp.h>
#include <lwip/sockets.h>
#include "dns_protocol.h"
#include "fnv1a.h"

static String serialInputBuffer = "";
static esp_reset_reason_t bootResetReason = ESP_RST_UNKNOWN;
static esp_err_t bootCoredumpStatus = ESP_ERR_NOT_FOUND;
static size_t bootCoredumpSize = 0;
static char bootCoredumpPanic[160] = "";

static const char* resetReasonToString(esp_reset_reason_t reason) {
    switch (reason) {
        case ESP_RST_POWERON:    return "POWERON";
        case ESP_RST_EXT:        return "EXT_PIN";
        case ESP_RST_SW:         return "SW_RESTART";
        case ESP_RST_PANIC:      return "PANIC";
        case ESP_RST_INT_WDT:    return "INT_WDT";
        case ESP_RST_TASK_WDT:   return "TASK_WDT";
        case ESP_RST_WDT:        return "OTHER_WDT";
        case ESP_RST_DEEPSLEEP:  return "DEEPSLEEP";
        case ESP_RST_BROWNOUT:   return "BROWNOUT";
        case ESP_RST_SDIO:       return "SDIO";
        case ESP_RST_USB:        return "USB";
        case ESP_RST_JTAG:       return "JTAG";
        case ESP_RST_EFUSE:      return "EFUSE";
        case ESP_RST_PWR_GLITCH: return "PWR_GLITCH";
        case ESP_RST_CPU_LOCKUP: return "CPU_LOCKUP";
        default:                 return "UNKNOWN";
    }
}

void printHelp() {
    Serial.println("\n--- Serial CLI Commands ---");
    Serial.println("  stats           : Show system telemetry, memory, and DNS stats");
    Serial.println("  mode [home|travel]: Show or toggle operating mode");
    Serial.println("  portal [sec|off]: Captive portal login bypass (default 300s)");
    Serial.println("  battery         : Show battery voltage and percentage");
    Serial.println("  scan            : Scan 2.4GHz Wi-Fi channels for nearby networks");
    Serial.println("  join <ssid> [pw]: Connect to upstream Wi-Fi in travel mode (quote names with spaces)");
    Serial.println("  power [on|off]  : Toggle low-power mode (160MHz CPU + 11dBm TX)");
    Serial.println("  log [N]         : Show last N real-time queries (default 15)");
    Serial.println("  hosts           : List local custom DNS records");
    Serial.println("  hosts add <d> <i>: Add custom local DNS record");
    Serial.println("  hosts del <d>   : Delete custom local DNS record");
    Serial.println("  query <domain>  : Send live RFC 1035 DNS query to Port 53 server");
    Serial.println("  lookup <domain> : Test if a domain is blocked or forwarded");
    Serial.println("  top             : Show top 10 blocked and queried domains");
    Serial.println("  reload          : Trigger blocklist re-download");
    Serial.println("  pause <sec>     : Pause blocking for N seconds (e.g. pause 300)");
    Serial.println("  resume          : Resume ad-blocking immediately");
    Serial.println("  coredump [clear]: Inspect or erase stored flash coredump");
    Serial.println("  resetstats      : Reset cumulative query counters and clear logs");
    Serial.println("  reboot          : Reboot ESP32");
    Serial.println("  help            : Show this help message");
    Serial.println("---------------------------\n");
}

void printStats() {
    uint32_t uptimeSec = uptimeSeconds();
    uint32_t days = uptimeSec / 86400;
    uint32_t hours = (uptimeSec % 86400) / 3600;
    uint32_t mins = (uptimeSec % 3600) / 60;
    uint32_t secs = uptimeSec % 60;

    Serial.println("\n========== System Telemetry & DNS Statistics ==========");
    Serial.printf("Operating Mode:   %s\n",
                  WifiManager::instance().isTravelMode() ? "✈️ POCKET TRAVEL HOTSPOT" : "🏡 HOME DNS SERVER");
    Serial.printf("IP Address:       %s (mDNS: %s.local)\n",
                  WifiManager::instance().getLocalIP().toString().c_str(), MDNS_HOSTNAME);
    if (WifiManager::instance().isTravelMode()) {
        Serial.printf("Hotspot SSID:     %s (Clients: %d)\n",
                      WifiManager::instance().getTravelApSSID().c_str(),
                      WifiManager::instance().getConnectedStationsCount());
        Serial.printf("Upstream Wi-Fi:   %s (%s, RSSI: %d dBm)\n",
                      WifiManager::instance().getUpstreamSSID().c_str(),
                      WifiManager::instance().isConnected() ? "Connected" : "Disconnected",
                      WifiManager::instance().getRSSI());
    } else {
        Serial.printf("Wi-Fi Signal:     %d dBm (SSID: %s)\n", WiFi.RSSI(), WifiManager::instance().getUpstreamSSID().c_str());
        String ll6 = WifiManager::instance().getLinkLocalIPv6();
        String g6 = WifiManager::instance().getGlobalIPv6();
        if (ll6.length() > 0) Serial.printf("IPv6 Link-Local:  %s\n", ll6.c_str());
        if (g6.length() > 0)  Serial.printf("IPv6 Global:      %s\n", g6.c_str());
    }

    if (BatteryManager::instance().isBatteryConnected()) {
        Serial.printf("Battery Power:    %.2f V (%d%%)\n",
                      BatteryManager::instance().getVoltage(),
                      BatteryManager::instance().getPercentage());
    } else {
        Serial.println("Power Source:     USB 5V Powered");
    }
    Serial.printf("Low Power Mode:   %s (CPU: %u MHz)\n",
                  BatteryManager::instance().isLowPowerMode() ? "ACTIVE (160MHz)" : "OFF (240MHz)",
                  static_cast<unsigned int>(getCpuFrequencyMhz()));

    if (WifiManager::instance().isCaptivePortalDetected()) {
        Serial.println("Captive Portal:   ⚠️ DETECTED! Internet login required on upstream.");
    }
    if (BlocklistManager::instance().isPortalLoginActive()) {
        Serial.printf("Portal Bypass:    🔓 ACTIVE (%u seconds remaining)\n",
                      static_cast<unsigned int>(BlocklistManager::instance().getPortalLoginRemainingSec()));
    }

    Serial.printf("Uptime:           %ud %uh %um %us\n",
                  static_cast<unsigned int>(days), static_cast<unsigned int>(hours),
                  static_cast<unsigned int>(mins), static_cast<unsigned int>(secs));
    Serial.printf("Reset Reason:     %s (%d)\n", resetReasonToString(bootResetReason), static_cast<int>(bootResetReason));
    if (bootCoredumpStatus == ESP_OK) {
        Serial.printf("Core Dump:        PRESENT (%u B)%s%s\n",
                      (unsigned int)bootCoredumpSize,
                      bootCoredumpPanic[0] ? " - " : "",
                      bootCoredumpPanic);
    } else {
        Serial.printf("Core Dump:        %s\n",
                      bootCoredumpStatus == ESP_ERR_NOT_FOUND ? "None" : esp_err_to_name(bootCoredumpStatus));
    }
    Serial.printf("Free Heap:        %u KB (Internal SRAM, Min: %u KB)\n",
                  (unsigned int)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024),
                  (unsigned int)(heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL) / 1024));
    Serial.printf("Min Free Heap:    %u KB (All)\n",
                  (unsigned int)(esp_get_minimum_free_heap_size() / 1024));
    Serial.printf("Loop Stack HWM:   %u B free\n",
                  (unsigned int)uxTaskGetStackHighWaterMark(NULL));
    Serial.printf("Free PSRAM:       %.2f MB / %.2f MB\n",
                  (float)heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / (1024.0f * 1024.0f),
                  (float)ESP.getPsramSize() / (1024.0f * 1024.0f));
    Serial.printf("Blocklist Size:   %u active domains (Download: %s, Cache Save: %s)\n",
                  (unsigned int)BlocklistManager::instance().getBlocklistCount(),
                  BlocklistManager::instance().getLastDownloadSucceeded() ? "OK" : "Pending/Failed",
                  BlocklistManager::instance().getLastCacheSaveSucceeded() ? "OK" : "Failed");
    Serial.printf("Blocking Status:  %s\n",
                  BlocklistManager::instance().isPaused() ? "PAUSED" : "ACTIVE");
    Serial.println("-------------------------------------------------------");
    Serial.printf("Total Queries:    %u\n", static_cast<unsigned int>(StatsManager::instance().getTotalQueries()));
    Serial.printf("Blocked Queries:  %u (%.1f%%)\n",
                  static_cast<unsigned int>(StatsManager::instance().getBlockedQueries()),
                  StatsManager::instance().getBlockedPercentage());
    Serial.printf("Forwarded:        %u\n", static_cast<unsigned int>(StatsManager::instance().getForwardedQueries()));
    Serial.printf("Cache Hits:       %u (%.1f%%)\n",
                  static_cast<unsigned int>(StatsManager::instance().getCacheHits()),
                  StatsManager::instance().getCacheHitPercentage());
    Serial.printf("DNS Cache:        %u / %u slots (%u evictions)\n",
                  (unsigned int)DnsCache::instance().count(),
                  (unsigned int)DNS_CACHE_SIZE,
                  (unsigned int)DnsCache::instance().evictions());
    Serial.printf("Local DNS:        %u\n", static_cast<unsigned int>(StatsManager::instance().getLocalDnsQueries()));
    Serial.println("=======================================================\n");
}

void processSerialCommand(const String& rawCmd) {
    String cmd = rawCmd;
    cmd.trim();
    if (cmd.length() == 0) return;

    if (cmd.equalsIgnoreCase("help") || cmd.equalsIgnoreCase("?")) {
        printHelp();
    } else if (cmd.equalsIgnoreCase("stats") || cmd.equalsIgnoreCase("s")) {
        printStats();
    } else if (cmd.startsWith("mode")) {
        int spaceIdx = cmd.indexOf(' ');
        if (spaceIdx > 0) {
            String arg = cmd.substring(spaceIdx + 1);
            arg.trim();
            arg.toLowerCase();
            if (arg == "travel" || arg == "hotspot") {
                WifiManager::instance().setOperatingMode(MODE_TRAVEL);
            } else if (arg == "home" || arg == "dns") {
                if (!WifiManager::instance().setOperatingMode(MODE_HOME)) {
                    Serial.println("Set up Home Wi-Fi in the dashboard Settings tab first.");
                }
            } else {
                Serial.println("Usage: mode [home | travel]");
            }
        } else {
            Serial.printf("Current Operating Mode: %s\n",
                          WifiManager::instance().isTravelMode() ? "✈️ Pocket Travel Hotspot" : "🏡 Home DNS Mode");
        }
    } else if (cmd.startsWith("portal")) {
        int spaceIdx = cmd.indexOf(' ');
        if (spaceIdx > 0) {
            String arg = cmd.substring(spaceIdx + 1);
            arg.trim();
            arg.toLowerCase();
            if (arg == "off" || arg == "stop" || arg == "end") {
                BlocklistManager::instance().endPortalLogin();
            } else {
                uint32_t sec = arg.toInt();
                if (sec == 0) sec = 300;
                BlocklistManager::instance().startPortalLogin(sec);
            }
        } else {
            BlocklistManager::instance().startPortalLogin(300);
        }
    } else if (cmd.equalsIgnoreCase("battery") || cmd.equalsIgnoreCase("bat")) {
        if (BatteryManager::instance().isBatteryConnected()) {
            Serial.printf("\n[Battery] Voltage: %.2f V | Charge: %d%%\n\n",
                          BatteryManager::instance().getVoltage(),
                          BatteryManager::instance().getPercentage());
        } else {
            Serial.println("\n[Battery] No battery detected (powered via USB 5V).\n");
        }
    } else if (cmd.equalsIgnoreCase("scan")) {
        Serial.println("\n[WiFi] Scanning 2.4GHz channels...");
        auto list = WifiManager::instance().scanAvailableNetworks();
        Serial.println("-----------------------------------------------------------------");
        Serial.printf(" %-32s | %-6s | %-12s | %s\n", "SSID", "RSSI", "Security", "Channel");
        Serial.println("-----------------------------------------------------------------");
        for (const auto& net : list) {
            Serial.printf(" %-32s | %3d dBm | %-12s | %d\n",
                          net.ssid.c_str(), net.rssi, net.is_open ? "Open" : "Encrypted", net.channel);
        }
        Serial.println("-----------------------------------------------------------------\n");
    } else if (cmd.startsWith("join ")) {
        String args = cmd.substring(5);
        args.trim();
        // A name with spaces (an iPhone's "Sam's iPhone") goes in quotes: join "Sam's iPhone" pass
        String ssid, pass;
        int close = args.startsWith("\"") ? args.indexOf('"', 1) : -1;
        if (close > 0) {
            ssid = args.substring(1, close);
            pass = args.substring(close + 1);
        } else {
            int space = args.indexOf(' ');
            ssid = (space > 0) ? args.substring(0, space) : args;
            pass = (space > 0) ? args.substring(space + 1) : "";
        }
        pass.trim();
        Serial.printf("[WiFi] Attempting to connect to '%s'...\n", ssid.c_str());
        WifiManager::instance().connectToUpstream(ssid, pass);
    } else if (cmd.startsWith("power")) {
        int spaceIdx = cmd.indexOf(' ');
        if (spaceIdx > 0) {
            String arg = cmd.substring(spaceIdx + 1);
            arg.trim();
            arg.toLowerCase();
            bool enable = (arg == "on" || arg == "low" || arg == "1" || arg == "true");
            BatteryManager::instance().setLowPowerMode(enable);
        } else {
            Serial.printf("Low Power Mode: %s\n",
                          BatteryManager::instance().isLowPowerMode() ? "ON (160MHz)" : "OFF (240MHz)");
        }
    } else if (cmd.startsWith("lookup ") || cmd.startsWith("test ")) {
        int spaceIdx = cmd.indexOf(' ');
        String domain = cmd.substring(spaceIdx + 1);
        domain.trim();
        domain.toLowerCase();
        if (domain.endsWith(".")) {
            domain = domain.substring(0, domain.length() - 1);
        }

        if (domain.length() == 0) {
            Serial.println("Usage: lookup <domain>");
            return;
        }

        int64_t t0 = esp_timer_get_time();
        IPAddress customIp;
        bool isLocal = StorageManager::instance().resolveCustomRecord(domain.c_str(), customIp);
        uint64_t h = fnv1a64(domain.c_str(), domain.length());
        bool blocked = !isLocal && BlocklistManager::instance().isDomainBlocked(domain.c_str(), h);
        int64_t elapsedUs = esp_timer_get_time() - t0;

        Serial.printf("\n[Lookup Test] Domain: %s\n", domain.c_str());
        Serial.printf("              FNV-1a Hash: 0x%016llx\n", (unsigned long long)h);
        if (isLocal) {
            Serial.printf("              Result:      📌 LOCAL DNS RECORD -> %s (TTL: 60s)\n", customIp.toString().c_str());
        } else {
            Serial.printf("              Result:      %s\n",
                          blocked ? "⛔ BLOCKED (Returns 0.0.0.0 / ::)" : "✅ ALLOWED (Forward to upstream)");
        }
        Serial.printf("              Time:        %lld µs\n\n", (long long)elapsedUs);
    } else if (cmd.equalsIgnoreCase("reload")) {
        if (BlocklistManager::instance().requestRefresh()) {
            Serial.println("\n[System] Blocklist download & rebuild started in the background.");
        } else {
            Serial.println("\n[System] A blocklist update is already running.");
        }
    } else if (cmd.equalsIgnoreCase("top")) {
        std::vector<TopDomainItem> topBlocked, topQueried;
        StatsManager::instance().getTopBlocked(topBlocked, 10);
        StatsManager::instance().getTopQueried(topQueried, 10);

        Serial.println("\n--- Top Blocked Domains ---");
        if (topBlocked.empty()) {
            Serial.println("  (No blocked queries recorded yet)");
        } else {
            for (size_t i = 0; i < topBlocked.size(); i++) {
                Serial.printf("  %2u. %-40s (%u hits)\n",
                              (unsigned int)(i + 1), topBlocked[i].domain,
                              static_cast<unsigned int>(topBlocked[i].count));
            }
        }

        Serial.println("\n--- Top Queried Domains ---");
        if (topQueried.empty()) {
            Serial.println("  (No queries recorded yet)");
        } else {
            for (size_t i = 0; i < topQueried.size(); i++) {
                Serial.printf("  %2u. %-40s (%u queries)\n",
                              (unsigned int)(i + 1), topQueried[i].domain,
                              static_cast<unsigned int>(topQueried[i].count));
            }
        }
        Serial.println();
    } else if (cmd.startsWith("pause")) {
        int spaceIdx = cmd.indexOf(' ');
        uint32_t sec = 300; // default 5 min
        if (spaceIdx > 0) {
            sec = cmd.substring(spaceIdx + 1).toInt();
            if (sec == 0) sec = 300;
        }
        BlocklistManager::instance().pauseBlocking(sec);
        Serial.printf("[System] Ad-blocking paused for %u seconds.\n", static_cast<unsigned int>(sec));
    } else if (cmd.equalsIgnoreCase("resume")) {
        BlocklistManager::instance().resumeBlocking();
        Serial.println("[System] Ad-blocking resumed!");
    } else if (cmd.startsWith("log")) {
        int spaceIdx = cmd.indexOf(' ');
        size_t limit = 15;
        if (spaceIdx > 0) {
            limit = cmd.substring(spaceIdx + 1).toInt();
            if (limit == 0) limit = 15;
        }
        std::vector<RecentQueryItem> recent;
        StatsManager::instance().getRecentQueries(recent, limit);

        Serial.printf("\n--- Recent %u DNS Queries (From PSRAM) ---\n", (unsigned int)recent.size());
        if (recent.empty()) {
            Serial.println("  (No queries recorded yet)");
        } else {
            uint32_t nowSec = uptimeSeconds();
            Serial.printf("  %-8s %-16s %-6s %-35s %s\n", "Time", "Client IP", "Type", "Domain", "Status");
            Serial.println("  --------------------------------------------------------------------------------");
            for (const auto& q : recent) {
                uint32_t diff = (nowSec >= q.timestamp) ? (nowSec - q.timestamp) : 0;
                char timeStr[16];
                snprintf(timeStr, sizeof(timeStr), "%us ago", static_cast<unsigned int>(diff));

                const char* statusStr = "UNKNOWN";
                if (q.status == 0) statusStr = "⛔ BLOCKED";
                else if (q.status == 1) statusStr = "🟢 FORWARDED";
                else if (q.status == 2) statusStr = "⚡ CACHED";
                else if (q.status == 3) statusStr = "📌 LOCAL DNS";

                Serial.printf("  %-8s %-16s %-6s %-35s %s\n",
                              timeStr, q.clientIp, q.qtypeStr, q.domain, statusStr);
            }
        }
        Serial.println("--------------------------------------------------------------------------------\n");
    } else if (cmd.startsWith("hosts")) {
        String sub = cmd.substring(5);
        sub.trim();
        if (sub.startsWith("add ")) {
            String rest = sub.substring(4);
            rest.trim();
            int sp = rest.indexOf(' ');
            if (sp > 0) {
                String d = rest.substring(0, sp);
                String ip = rest.substring(sp + 1);
                d.trim(); ip.trim();
                if (StorageManager::instance().addCustomDnsRecord(d, ip)) {
                    Serial.printf("[Hosts] Added: %s -> %s\n", d.c_str(), ip.c_str());
                } else {
                    Serial.println("[Hosts] Failed to add (invalid domain or IP)!");
                }
            } else {
                Serial.println("Usage: hosts add <domain> <ip>");
            }
        } else if (sub.startsWith("del ")) {
            String d = sub.substring(4);
            d.trim();
            if (StorageManager::instance().removeCustomDnsRecord(d)) {
                Serial.printf("[Hosts] Removed: %s\n", d.c_str());
            } else {
                Serial.println("[Hosts] Domain not found!");
            }
        } else {
            std::vector<CustomDnsRecord> list;
            StorageManager::instance().loadCustomDnsRecords(list);
            Serial.printf("\n--- Local Custom DNS Records (%u total) ---\n", (unsigned int)list.size());
            if (list.empty()) {
                Serial.println("  (None configured. Use: hosts add <domain> <ip>)");
            } else {
                for (size_t i = 0; i < list.size(); i++) {
                    Serial.printf("  %2u. %-30s -> %s\n", (unsigned int)(i + 1), list[i].domain.c_str(), list[i].ip.c_str());
                }
            }
            Serial.println("-------------------------------------------\n");
        }
    } else if (cmd.startsWith("query ")) {
        String domain = cmd.substring(6);
        domain.trim();
        domain.toLowerCase();
        if (domain.endsWith(".")) domain = domain.substring(0, domain.length() - 1);
        if (domain.length() == 0) {
            Serial.println("Usage: query <domain>");
            return;
        }
        if (domain.length() > 238 || domain.indexOf(' ') >= 0 || domain.indexOf('\t') >= 0) {
            Serial.println("[DNS Client] Invalid or oversized domain name (max 238 chars).");
            return;
        }

        uint8_t packet[256];
        memset(packet, 0, sizeof(packet));
        DnsHeader* h = (DnsHeader*)packet;
        h->id = htons(0x1337);
        h->flags = htons(0x0100);
        h->qdcount = htons(1);

        size_t offset = sizeof(DnsHeader);
        int start = 0;
        while (start < static_cast<int>(domain.length())) {
            int dot = domain.indexOf('.', start);
            if (dot == -1) dot = domain.length();
            int labelLen = dot - start;
            if (labelLen <= 0 || labelLen > 63 || offset + 1 + static_cast<size_t>(labelLen) + 5 > sizeof(packet)) {
                Serial.println("[DNS Client] Invalid domain label length or packet overflow.");
                return;
            }
            packet[offset++] = (uint8_t)labelLen;
            for (int i = 0; i < labelLen; i++) {
                packet[offset++] = (uint8_t)domain[start + i];
            }
            start = dot + 1;
        }
        packet[offset++] = 0x00;
        packet[offset++] = 0x00;
        packet[offset++] = 0x01;
        packet[offset++] = 0x00;
        packet[offset++] = 0x01;
        size_t queryLen = offset;

        // Query our own port 53 server over the loopback interface. lwIP here does not loop
        // packets sent to the board's own Wi-Fi/AP address back to local sockets, so those
        // queries were silently lost. A plain socket keeps send errors visible.
        IPAddress target(127, 0, 0, 1);
        int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (sock < 0) {
            Serial.printf("[DNS Client] socket() failed: errno %d\n", errno);
            return;
        }
        struct timeval rcvTimeout = { 0, 100000 }; // 100 ms per recv attempt
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &rcvTimeout, sizeof(rcvTimeout));

        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(DNS_PORT);
        inet_pton(AF_INET, target.toString().c_str(), &dst.sin_addr);

        int64_t t0 = esp_timer_get_time();
        if (sendto(sock, packet, queryLen, 0, (struct sockaddr*)&dst, sizeof(dst)) < 0) {
            Serial.printf("[DNS Client] sendto %s:53 failed: errno %d\n", target.toString().c_str(), errno);
            close(sock);
            return;
        }

        uint32_t waitStart = millis();
        bool received = false;
        while (millis() - waitStart < 2500) {
            if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset();
            uint8_t respBuf[512];
            int readBytes = recv(sock, respBuf, sizeof(respBuf), 0);
            if (readBytes >= (int)sizeof(DnsHeader)) {
                DnsHeader* rh = (DnsHeader*)respBuf;
                uint16_t rflags = ntohs(rh->flags);
                if (ntohs(rh->id) != 0x1337 || (rflags & 0x8000) == 0) {
                    continue;
                }

                int64_t elapsedUs = esp_timer_get_time() - t0;
                received = true;

                Serial.printf("\n--- DNS Query Response: %s (server %s) ---\n", domain.c_str(), target.toString().c_str());
                Serial.printf("Response Size: %d bytes (Round-trip: %lld µs / %.2f ms)\n",
                              readBytes, (long long)elapsedUs, elapsedUs / 1000.0f);

                uint16_t ancount = ntohs(rh->ancount);
                uint8_t rcode = rflags & 0x000F;
                Serial.printf("Flags: 0x%04X, RCODE: %u, Answer Count: %u\n", rflags, rcode, ancount);

                if (ancount > 0 && static_cast<size_t>(readBytes) > queryLen) {
                    size_t ansOffset = DnsProtocol::skipName(respBuf, static_cast<size_t>(readBytes), queryLen);
                    if (ansOffset != 0 && ansOffset + 10 <= static_cast<size_t>(readBytes)) {
                        uint16_t atype = (respBuf[ansOffset] << 8) | respBuf[ansOffset + 1];
                        uint32_t ttl = ((uint32_t)respBuf[ansOffset + 4] << 24) |
                                       ((uint32_t)respBuf[ansOffset + 5] << 16) |
                                       ((uint32_t)respBuf[ansOffset + 6] << 8) |
                                       (uint32_t)respBuf[ansOffset + 7];
                        uint16_t rdlength = (respBuf[ansOffset + 8] << 8) | respBuf[ansOffset + 9];
                        if (atype == 1 && rdlength == 4 && ansOffset + 14 <= (size_t)readBytes) {
                            IPAddress ip(respBuf[ansOffset + 10], respBuf[ansOffset + 11],
                                          respBuf[ansOffset + 12], respBuf[ansOffset + 13]);
                            Serial.printf("Answer: A -> %s (TTL: %u seconds)\n",
                                          ip.toString().c_str(), static_cast<unsigned int>(ttl));
                            if (ip == IPAddress(0, 0, 0, 0)) {
                                Serial.println(">>> ⚛️ BLOCKED by Planck! <<<");
                            } else {
                                Serial.println(">>> ✅ RESOLVED (not blocked) <<<");
                            }
                        } else if (atype == 28 && rdlength == 16 && ansOffset + 26 <= (size_t)readBytes) {
                            char v6Buf[48];
                            inet_ntop(AF_INET6, respBuf + ansOffset + 10, v6Buf, sizeof(v6Buf));
                            Serial.printf("Answer: AAAA -> %s (TTL: %u seconds)\n",
                                          v6Buf, static_cast<unsigned int>(ttl));
                        } else {
                            Serial.printf("Answer: TYPE=%u, RDLENGTH=%u (TTL: %u seconds)\n",
                                          atype, rdlength, static_cast<unsigned int>(ttl));
                        }
                    }
                } else if (rcode == 0 && ancount == 0) {
                    Serial.println("Answer: NOERROR (NODATA)");
                }
                Serial.println("----------------------------------------------\n");
                break;
            }
        }
        close(sock);
        if (!received) {
            Serial.printf("[DNS Client] Query for %s to %s timed out after 2500 ms.\n", domain.c_str(), target.toString().c_str());
        }
    } else if (cmd.startsWith("probe ")) {
        String target = cmd.substring(6);
        target.trim();
        IPAddress targetIp;
        if (targetIp.fromString(target)) {
            WiFiUDP udp;
            udp.begin(0);
            udp.beginPacket(targetIp, 12345);
            udp.print("probe");
            udp.endPacket();
            udp.stop();
            Serial.printf("[System] Sent probe packet to %s from %s\n", targetIp.toString().c_str(), WiFi.localIP().toString().c_str());
        } else {
            Serial.println("Invalid IP address.");
        }
    } else if (cmd.equalsIgnoreCase("coredump") || cmd.equalsIgnoreCase("coredump clear")) {
        if (cmd.equalsIgnoreCase("coredump clear")) {
            esp_err_t err = esp_core_dump_image_erase();
            if (err == ESP_OK) {
                bootCoredumpStatus = ESP_ERR_NOT_FOUND;
                bootCoredumpSize = 0;
                bootCoredumpPanic[0] = '\0';
                Serial.println("[System] Flash core dump erased.");
            } else {
                Serial.printf("[System] Failed to erase core dump: %s\n", esp_err_to_name(err));
            }
        } else {
            if (bootCoredumpStatus == ESP_OK) {
                Serial.printf("[System] Core dump present (%u B)%s%s\n",
                              (unsigned int)bootCoredumpSize,
                              bootCoredumpPanic[0] ? ": " : "",
                              bootCoredumpPanic);
            } else {
                Serial.printf("[System] Core dump status: %s\n",
                              bootCoredumpStatus == ESP_ERR_NOT_FOUND ? "None" : esp_err_to_name(bootCoredumpStatus));
            }
        }
    } else if (cmd.equalsIgnoreCase("resetstats")) {
        StatsManager::instance().resetStats();
        Serial.println("[Stats] Query counters and logs reset (flash cleared).");
    } else if (cmd.equalsIgnoreCase("reboot")) {
        StatsManager::instance().saveIfDirty(true);
        Serial.println("[System] Rebooting ESP32...");
        delay(200);
        ESP.restart();
    } else {
        Serial.printf("Unknown command: '%s'. Type 'help' for commands.\n", cmd.c_str());
    }
}

void handleSerialCommands() {
    static const size_t MAX_SERIAL_LINE_LEN = 256;
    static bool serialLineOverflow = false;
    while (Serial.available() > 0) {
        char c = (char)Serial.read();
        if (c == '\r') continue;
        if (c == '\n') {
            if (serialLineOverflow) {
                Serial.println("[System] Serial command exceeded 256-character limit; ignored.");
                serialLineOverflow = false;
            } else {
                serialInputBuffer.trim();
                if (serialInputBuffer.length() > 0) {
                    processSerialCommand(serialInputBuffer);
                }
            }
            serialInputBuffer = "";
        } else if (!serialLineOverflow) {
            if (serialInputBuffer.length() < MAX_SERIAL_LINE_LEN) {
                serialInputBuffer += c;
            } else {
                serialLineOverflow = true;
            }
        }
    }
}

static uint32_t buttonPressStartMs = 0;
static uint32_t buttonReleaseStartMs = 0;
static bool buttonPressed = false;
static const uint32_t BUTTON_RELEASE_DEBOUNCE_MS = 50;

// The LED pin doubles as SD chip-select on the XIAO Sense; don't touch it while SD is mounted
static bool ledUsable() {
    return USER_LED_PIN != SD_CS_PIN || !StorageManager::instance().isSDAvailable();
}

void handleBootButton() {
    uint32_t now = millis();
    int state = digitalRead(BOOT_BUTTON_PIN);
    if (state == LOW) { // Button is pressed (active low)
        buttonReleaseStartMs = 0;
        if (!buttonPressed) {
            buttonPressed = true;
            buttonPressStartMs = now;
        } else {
            uint32_t duration = now - buttonPressStartMs;
            if (!ledUsable()) {
                // No visual feedback available
            } else if (duration >= BUTTON_FACTORY_RESET_MS) {
                digitalWrite(USER_LED_PIN, (now / 80) % 2); // Very fast blink for factory reset
            } else if (duration >= BUTTON_MODE_TOGGLE_MS) {
                digitalWrite(USER_LED_PIN, (now / 250) % 2); // Medium blink for mode toggle
            }
        }
    } else { // Button is released (require 50 ms stable HIGH to debounce momentary bounce)
        if (buttonPressed) {
            if (buttonReleaseStartMs == 0) {
                buttonReleaseStartMs = now;
                return;
            }
            if (now - buttonReleaseStartMs < BUTTON_RELEASE_DEBOUNCE_MS) {
                return;
            }

            uint32_t duration = buttonReleaseStartMs - buttonPressStartMs;
            buttonPressed = false;
            buttonReleaseStartMs = 0;
            if (ledUsable()) {
                digitalWrite(USER_LED_PIN, HIGH); // LED OFF (active low)
            }

            if (duration >= BUTTON_FACTORY_RESET_MS) {
                Serial.printf("\n[Button] BOOT held for %u ms -> Triggering Factory Reset!\n", (unsigned int)duration);
                WifiManager::instance().resetToDefaults();
            } else if (duration >= BUTTON_MODE_TOGGLE_MS) {
                OperatingMode newMode = WifiManager::instance().isTravelMode() ? MODE_HOME : MODE_TRAVEL;
                Serial.printf("\n[Button] BOOT held for %u ms -> Toggling mode to %s!\n",
                              (unsigned int)duration, newMode == MODE_TRAVEL ? "Pocket Travel Hotspot" : "Home DNS");
                if (!WifiManager::instance().setOperatingMode(newMode)) {
                    Serial.println("[Button] Staying in Travel mode: no Home Wi-Fi configured.");
                }
            }
        }
    }
}

void printStartupBanner() {
    Serial.println("\n========================================================");
    Serial.println("   ⚛️  PLANCK: Micro-Scale Network Shield & Ad Blocker  ");
    Serial.println("========================================================");
    Serial.printf(" Hardware:      Seeed Studio XIAO ESP32S3 Sense\n");
    Serial.printf(" CPU Frequency: %u MHz (Dual Core Xtensa LX7)\n", static_cast<unsigned int>(getCpuFrequencyMhz()));
    Serial.printf(" Flash Size:    %u MB\n", static_cast<unsigned int>(ESP.getFlashChipSize() / (1024 * 1024)));
    Serial.printf(" Total PSRAM:   %.2f MB (Octal OPI)\n", (float)ESP.getPsramSize() / (1024.0f * 1024.0f));
    Serial.printf(" Free PSRAM:    %.2f MB\n", (float)heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / (1024.0f * 1024.0f));
    Serial.printf(" Free Heap:     %u KB (Internal SRAM)\n", (unsigned int)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024));
    Serial.println("========================================================\n");
}

void setup() {
    Serial.begin(115200);
    // Allow USB CDC time to attach (exit early once attached or on battery)
    for (int i = 0; i < 10 && !Serial; ++i) {
        delay(100);
    }

    printStartupBanner();

    bootResetReason = esp_reset_reason();
    bootCoredumpStatus = esp_core_dump_image_check();
    if (bootCoredumpStatus == ESP_OK) {
        size_t addr = 0;
        esp_core_dump_image_get(&addr, &bootCoredumpSize);
        esp_core_dump_get_panic_reason(bootCoredumpPanic, sizeof(bootCoredumpPanic));
        Serial.printf("[Boot] Reset Reason: %s (%d) | ⚠️ Core dump present (%u B)%s%s\n",
                      resetReasonToString(bootResetReason), static_cast<int>(bootResetReason),
                      (unsigned int)bootCoredumpSize,
                      bootCoredumpPanic[0] ? ": " : "",
                      bootCoredumpPanic);
    } else {
        Serial.printf("[Boot] Reset Reason: %s (%d) | Core dump: %s\n",
                      resetReasonToString(bootResetReason), static_cast<int>(bootResetReason),
                      bootCoredumpStatus == ESP_ERR_NOT_FOUND ? "none" : esp_err_to_name(bootCoredumpStatus));
    }

    // 1. Initialize Storage (LittleFS + MicroSD on Sense pins)
    bool storageOk = StorageManager::instance().begin();

    // Initialize Hardware BOOT Button (GPIO 0) & Battery ADC Monitor
    pinMode(BOOT_BUTTON_PIN, INPUT_PULLUP);
    BatteryManager::instance().begin();

    SystemSettings settings;
    if (StorageManager::instance().loadSettings(settings)) {
        Serial.println("[System] Custom settings loaded from LittleFS.");
        if (settings.travel_ap_ssid == "AdShield") {
            settings.travel_ap_ssid = TRAVEL_AP_SSID;
            settings.travel_ap_password = TRAVEL_AP_PASSWORD;
            StorageManager::instance().saveSettings(settings);
        }
    } else {
        Serial.println("[System] Using default settings.");
        settings.admin_password = ADMIN_PASSWORD;
        settings.upstream_primary = UPSTREAM_PRIMARY_IP;
        settings.upstream_fallback = UPSTREAM_FALLBACK_IP;
        settings.block_subdomains = DEFAULT_BLOCK_SUBDOMAINS;
        settings.led_blink = DEFAULT_LED_BLINK;
        settings.operating_mode = DEFAULT_OPERATING_MODE;
        settings.low_power_mode = false;
        settings.travel_ap_ssid = TRAVEL_AP_SSID;
        settings.travel_ap_password = TRAVEL_AP_PASSWORD;
        StorageManager::instance().saveSettings(settings);
    }

    if (settings.low_power_mode) {
        BatteryManager::instance().setLowPowerMode(true);
    }

    // 2. Initialize Analytics & DNS Cache in PSRAM
    StatsManager::instance().begin();
    DnsCache::instance().begin(DNS_CACHE_SIZE);

    // 3. Initialize Blocklist Engine & Load Persistent Cache
    BlocklistManager::instance().setBlockSubdomains(settings.block_subdomains);
    BlocklistManager::instance().begin();

    // 4. Connect to Wi-Fi with static IP & power-saving configuration
    WifiManager::instance().begin();

    // 5. Initialize Upstream DNS Forwarder
    UpstreamManager::instance().begin(settings.upstream_primary.c_str(), settings.upstream_fallback.c_str());
    DotClient::instance().begin();
    DotClient::instance().setResolvers(settings.upstream_primary.c_str(), settings.upstream_fallback.c_str());
    DotClient::instance().setEnabled(settings.encrypted_dns);

    // 6. Start DNS Server on Core 1
    DnsServer::instance().setLedBlink(settings.led_blink);
    bool dnsOk = DnsServer::instance().begin();
    if (!dnsOk) {
        Serial.println("[ERROR] Failed to start DNS server on port 53!");
    }

    // 7. Start Web Dashboard on Core 1 (loopTask)
    bool webOk = WebDashboard::instance().begin(WEB_SERVER_PORT);

    // 8. Reconfigure Hardware Watchdog (20s timeout) to guard steady-state execution
    Serial.println("[System] Configuring Hardware Task Watchdog (TWDT)...");
    esp_task_wdt_config_t twdtConfig = {
        .timeout_ms = WATCHDOG_TIMEOUT_MS,
        .idle_core_mask = (1 << portNUM_PROCESSORS) - 1,
        .trigger_panic = true
    };
    esp_err_t wdtErr = esp_task_wdt_reconfigure(&twdtConfig);
    if (wdtErr != ESP_OK) {
        esp_task_wdt_init(&twdtConfig);
    }
    esp_task_wdt_add(NULL); // Register main loopTask on Core 1

    // 9. Confirm OTA image valid to prevent rollback after healthy boot
    if (storageOk && dnsOk && webOk) {
        esp_err_t otaErr = esp_ota_mark_app_valid_cancel_rollback();
        if (otaErr == ESP_OK) {
            Serial.println("[OTA] Running firmware marked valid (rollback cancelled).");
        } else {
            Serial.printf("[OTA] Rollback check: %s\n", esp_err_to_name(otaErr));
        }
    } else {
        Serial.println("[OTA] Skipping rollback cancellation due to startup failure.");
    }

    Serial.println("\n[System] All systems initialized and running!");
    Serial.printf("[System] Point your router or devices' DNS to: %s\n",
                  WifiManager::instance().getLocalIP().toString().c_str());
    Serial.printf("[System] Access Web Dashboard at: http://%s or http://" MDNS_HOSTNAME ".local\n\n",
                  WifiManager::instance().getLocalIP().toString().c_str());
}

void loop() {
    // Reset hardware watchdog on Core 1 (loopTask)
    esp_task_wdt_reset();

    // Monitor physical BOOT button for mode switch (3s) and factory reset (10s)
    handleBootButton();

    // Process serial terminal commands
    handleSerialCommands();

    // Core 1 (loopTask) background worker tasks
    WifiManager::instance().loopWorker();
    WebDashboard::instance().loopWorker();
    BlocklistManager::instance().loopWorker();
    StatsManager::instance().saveIfDirty(false);

    if (buttonPressed || Serial.available() > 0) {
        delay(2);
    } else {
        delay(BatteryManager::instance().isLowPowerMode() ? 20 : 10);
    }
}
