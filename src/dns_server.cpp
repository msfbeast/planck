#include "dns_server.h"
#include "config.h"
#include "dns_protocol.h"
#include "blocklist_manager.h"
#include "dot_client.h"
#include "upstream_manager.h"
#include "dns_cache.h"
#include "stats_manager.h"
#include "wifi_manager.h"
#include "storage_manager.h"
#include "time_utils.h"
#include "fnv1a.h"
#include <WiFi.h>
#include <esp_heap_caps.h>
#include <esp_task_wdt.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>

static void dnsTaskEntry(void* param) {
    DnsServer* server = static_cast<DnsServer*>(param);
    server->runServerTask();
}

DnsServer& DnsServer::instance() {
    static DnsServer inst;
    return inst;
}

DnsServer::DnsServer() {
    _ledBlinkEnabled.store(DEFAULT_LED_BLINK);
}

DnsServer::~DnsServer() {
    _running.store(false);
    if (_taskHandle) {
        vTaskDelete(_taskHandle);
        _taskHandle = nullptr;
    }
    if (_udpServerFd >= 0) {
        close(_udpServerFd);
        _udpServerFd = -1;
    }
    if (_tcpServerFd >= 0) {
        close(_tcpServerFd);
        _tcpServerFd = -1;
    }
    if (_tcpClients) {
        for (int i = 0; i < MAX_TCP_CLIENTS; ++i) {
            if (_tcpClients[i].fd >= 0) close(_tcpClients[i].fd);
        }
        heap_caps_free(_tcpClients);
        _tcpClients = nullptr;
    }
    if (_workBuf) {
        heap_caps_free(_workBuf);
        _workBuf = nullptr;
    }
    if (_udpRxBuf) {
        heap_caps_free(_udpRxBuf);
        _udpRxBuf = nullptr;
    }
}

bool DnsServer::begin() {
    if (!_tcpClients) {
        _tcpClients = static_cast<TcpClientState*>(
            heap_caps_calloc(MAX_TCP_CLIENTS, sizeof(TcpClientState), MALLOC_CAP_SPIRAM));
        if (!_tcpClients) {
            _tcpClients = static_cast<TcpClientState*>(calloc(MAX_TCP_CLIENTS, sizeof(TcpClientState)));
        }
        if (!_tcpClients) {
            Serial.println("[DNS] Failed to allocate TCP client states!");
            return false;
        }
        for (int i = 0; i < MAX_TCP_CLIENTS; ++i) {
            _tcpClients[i].fd = -1;
        }
    }
    if (!_workBuf) {
        _workBuf = static_cast<uint8_t*>(heap_caps_malloc(WORK_BUF_SIZE, MALLOC_CAP_SPIRAM));
        if (!_workBuf) _workBuf = static_cast<uint8_t*>(malloc(WORK_BUF_SIZE));
    }
    if (!_udpRxBuf) {
        _udpRxBuf = static_cast<uint8_t*>(heap_caps_malloc(UDP_RX_BUF_SIZE, MALLOC_CAP_SPIRAM));
        if (!_udpRxBuf) _udpRxBuf = static_cast<uint8_t*>(malloc(UDP_RX_BUF_SIZE));
    }
    if (!_workBuf || !_udpRxBuf) {
        Serial.println("[DNS] Failed to allocate DNS server buffers!");
        return false;
    }

    // On the XIAO Sense the user LED shares GPIO21 with the SD card's chip-select.
    // Pulsing it while the SD card is mounted would corrupt SD transfers, so leave it alone.
    _ledPinAvailable = (USER_LED_PIN != SD_CS_PIN) || !StorageManager::instance().isSDAvailable();
    if (_ledPinAvailable) {
        pinMode(USER_LED_PIN, OUTPUT);
        digitalWrite(USER_LED_PIN, HIGH); // LED OFF (Active LOW)
    } else {
        Serial.println("[DNS] SD card shares the LED pin; blocked-query LED pulse disabled.");
    }

    // 1. Create UDP Server Socket on Port 53
    _udpServerFd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (_udpServerFd < 0) {
        Serial.println("[DNS] Failed to create UDP server socket!");
        return false;
    }

    int opt = 1;
    setsockopt(_udpServerFd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    int flags = fcntl(_udpServerFd, F_GETFL, 0);
    if (flags < 0 || fcntl(_udpServerFd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(_udpServerFd);
        _udpServerFd = -1;
        return false;
    }

    struct sockaddr_in udpBind;
    memset(&udpBind, 0, sizeof(udpBind));
    udpBind.sin_family = AF_INET;
    udpBind.sin_addr.s_addr = htonl(INADDR_ANY);
    udpBind.sin_port = htons(DNS_PORT);

    if (bind(_udpServerFd, (struct sockaddr*)&udpBind, sizeof(udpBind)) < 0) {
        Serial.println("[DNS] Failed to bind UDP port 53!");
        close(_udpServerFd);
        _udpServerFd = -1;
        return false;
    }

    // 2. Create TCP Server Socket on Port 53
    _tcpServerFd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (_tcpServerFd >= 0) {
        setsockopt(_tcpServerFd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        flags = fcntl(_tcpServerFd, F_GETFL, 0);
        if (flags >= 0) fcntl(_tcpServerFd, F_SETFL, flags | O_NONBLOCK);

        struct sockaddr_in tcpBind;
        memset(&tcpBind, 0, sizeof(tcpBind));
        tcpBind.sin_family = AF_INET;
        tcpBind.sin_addr.s_addr = htonl(INADDR_ANY);
        tcpBind.sin_port = htons(DNS_PORT);

        if (bind(_tcpServerFd, (struct sockaddr*)&tcpBind, sizeof(tcpBind)) == 0) {
            listen(_tcpServerFd, 5);
            Serial.println("[DNS] TCP port 53 listening.");
        } else {
            Serial.println("[DNS] Failed to bind TCP port 53 (TCP disabled).");
            close(_tcpServerFd);
            _tcpServerFd = -1;
        }
    }

    _running.store(true);

    // 3. Launch DNS server task pinned to Core 1
    BaseType_t res = xTaskCreatePinnedToCore(
        dnsTaskEntry,
        "DnsServerTask",
        8192,
        this,
        5,              // High priority
        &_taskHandle,
        1               // Pinned to Core 1
    );

    if (res != pdPASS) {
        Serial.println("[DNS] Failed to create FreeRTOS DNS task on Core 1!");
        _running.store(false);
        if (_udpServerFd >= 0) { close(_udpServerFd); _udpServerFd = -1; }
        if (_tcpServerFd >= 0) { close(_tcpServerFd); _tcpServerFd = -1; }
        return false;
    }

    Serial.println("[DNS] DNS Server listening on UDP/TCP port 53 (Core 1).");
    return true;
}

void DnsServer::triggerLedPulse() {
    if (!_ledBlinkEnabled.load() || !_ledPinAvailable) return;
    digitalWrite(USER_LED_PIN, LOW); // Turn LED ON (active low)
    uint32_t offAt = millis() + LED_PULSE_DURATION_MS;
    _ledTurnOffMs = (offAt == 0) ? 1 : offAt;
}

void DnsServer::updateLedState() {
    if (_ledTurnOffMs != 0 && millisReached(millis(), _ledTurnOffMs)) {
        digitalWrite(USER_LED_PIN, HIGH); // Turn LED OFF (active low)
        _ledTurnOffMs = 0;
    }
}

bool DnsServer::isAllowedClient(uint32_t clientIpNetOrder) const {
    uint32_t ip = ntohl(clientIpNetOrder);

    // Always allow loopback (127.0.0.0/8, e.g., Serial CLI `query`)
    if ((ip & 0xFF000000u) == 0x7F000000u) {
        return true;
    }

    if (WifiManager::instance().isTravelMode()) {
        // Travel Mode (AP+STA): accept only the Travel AP subnet (192.168.4.0/24),
        // dropping queries arriving from the upstream hotel/public Wi-Fi STA interface.
        IPAddress apIp = WifiManager::instance().getApIP();
        IPAddress apMask(TRAVEL_AP_SUBNET);
        uint32_t apIpHost = (static_cast<uint32_t>(apIp[0]) << 24) | (static_cast<uint32_t>(apIp[1]) << 16) |
                            (static_cast<uint32_t>(apIp[2]) << 8) | static_cast<uint32_t>(apIp[3]);
        uint32_t apMaskHost = (static_cast<uint32_t>(apMask[0]) << 24) | (static_cast<uint32_t>(apMask[1]) << 16) |
                              (static_cast<uint32_t>(apMask[2]) << 8) | static_cast<uint32_t>(apMask[3]);
        return (ip & apMaskHost) == (apIpHost & apMaskHost);
    }

    // Home Mode: allow same-subnet LAN, RFC 1918 private networks, and link-local (169.254.0.0/16)
    IPAddress localIp = WiFi.localIP();
    IPAddress subnet = WiFi.subnetMask();
    uint32_t localHost = (static_cast<uint32_t>(localIp[0]) << 24) | (static_cast<uint32_t>(localIp[1]) << 16) |
                         (static_cast<uint32_t>(localIp[2]) << 8) | static_cast<uint32_t>(localIp[3]);
    uint32_t maskHost = (static_cast<uint32_t>(subnet[0]) << 24) | (static_cast<uint32_t>(subnet[1]) << 16) |
                        (static_cast<uint32_t>(subnet[2]) << 8) | static_cast<uint32_t>(subnet[3]);
    if (localHost != 0 && maskHost != 0 && ((ip & maskHost) == (localHost & maskHost))) {
        return true;
    }

    if ((ip & 0xFF000000u) == 0x0A000000u) return true; // 10.0.0.0/8
    if ((ip & 0xFFF00000u) == 0xAC100000u) return true; // 172.16.0.0/12
    if ((ip & 0xFFFF0000u) == 0xC0A80000u) return true; // 192.168.0.0/16
    if ((ip & 0xFFFF0000u) == 0xA9FE0000u) return true; // 169.254.0.0/16
    return false;
}

bool DnsServer::allowUdpRate(uint32_t clientIpNetOrder, uint32_t costMilli) {
    uint32_t ipHost = ntohl(clientIpNetOrder);
    if ((ipHost & 0xFF000000u) == 0x7F000000u) {
        return true; // Loopback exempt
    }

    uint32_t now = millis();
    int matchIdx = -1;
    int freeIdx = -1;
    int oldestIdx = 0;
    uint32_t oldestAge = 0;

    for (size_t i = 0; i < UDP_RATE_TABLE_SIZE; ++i) {
        if (_rateTable[i].ip == clientIpNetOrder) {
            matchIdx = static_cast<int>(i);
            break;
        }
        if (_rateTable[i].ip == 0) {
            if (freeIdx == -1) freeIdx = static_cast<int>(i);
        } else {
            uint32_t age = now - _rateTable[i].lastSeenMs;
            if (age >= oldestAge) {
                oldestAge = age;
                oldestIdx = static_cast<int>(i);
            }
        }
    }

    if (matchIdx == -1) {
        matchIdx = (freeIdx != -1) ? freeIdx : oldestIdx;
        _rateTable[matchIdx].ip = clientIpNetOrder;
        _rateTable[matchIdx].lastRefillMs = now;
        _rateTable[matchIdx].lastSeenMs = now;
        _rateTable[matchIdx].tokens = UDP_RATE_BURST_MILLI;
    }

    UdpRateEntry& e = _rateTable[matchIdx];
    uint32_t elapsed = now - e.lastRefillMs;
    if (elapsed > 0) {
        uint64_t added = static_cast<uint64_t>(elapsed) * UDP_RATE_PER_SEC;
        uint64_t nextTokens = static_cast<uint64_t>(e.tokens) + added;
        e.tokens = (nextTokens > UDP_RATE_BURST_MILLI) ? UDP_RATE_BURST_MILLI : static_cast<uint32_t>(nextTokens);
        e.lastRefillMs = now;
    }
    e.lastSeenMs = now;

    if (e.tokens < costMilli) {
        return false;
    }
    e.tokens -= costMilli;
    return true;
}

bool DnsServer::sendTcpReply(int tcpIndex, uint32_t generation, const uint8_t* data, size_t len) {
    if (!_tcpClients || tcpIndex < 0 || tcpIndex >= MAX_TCP_CLIENTS) return false;
    TcpClientState& c = _tcpClients[tcpIndex];
    if (c.fd < 0 || c.generation != generation) return false;

    c.awaitingUpstream = false;
    if (!data || len == 0 || len > sizeof(c.txBuf) - 2) {
        closeTcpClient(tcpIndex);
        return false;
    }

    c.txBuf[0] = static_cast<uint8_t>((len >> 8) & 0xFF);
    c.txBuf[1] = static_cast<uint8_t>(len & 0xFF);
    memcpy(c.txBuf + 2, data, len);
    c.txLen = 2 + len;
    c.txSent = 0;
    c.lastActivityMs = millis();
    flushTcpClientWrite(tcpIndex);
    return true;
}

void DnsServer::abortTcpClient(int tcpIndex, uint32_t generation) {
    if (!_tcpClients || tcpIndex < 0 || tcpIndex >= MAX_TCP_CLIENTS) return;
    TcpClientState& c = _tcpClients[tcpIndex];
    if (c.fd >= 0 && c.generation == generation) {
        closeTcpClient(tcpIndex);
    }
}

bool DnsServer::processClientQuery(uint8_t* queryBuf, size_t queryLen,
                                   const struct sockaddr_in* clientAddr,
                                   bool isTcp, int tcpIndex) {
    if (!queryBuf || queryLen < sizeof(DnsHeader) || !_workBuf) return false;

    const DnsHeader* hdr = reinterpret_cast<const DnsHeader*>(queryBuf);
    uint16_t flags = ntohs(hdr->flags);
    // Ignore responses (QR=1) to prevent reflection/loops
    if ((flags & 0x8000) != 0) return false;

    uint16_t clientUdpMax = 512;
    bool hasOpt = false;
    uint8_t cacheFlags = DnsProtocol::extractQueryCacheFlags(queryBuf, queryLen, clientUdpMax, hasOpt);
    if (!hasOpt) {
        clientUdpMax = 512;
    } else {
        if (clientUdpMax < 512) clientUdpMax = 512;
        if (clientUdpMax > UpstreamManager::UDP_SAFE_MAX) clientUdpMax = UpstreamManager::UDP_SAFE_MAX;
    }

    auto sendLocalReply = [&](size_t respLen) {
        if (respLen == 0) return;
        if (!isTcp) {
            if (respLen > clientUdpMax) {
                respLen = DnsProtocol::truncateToQuestion(_workBuf, respLen);
                if (respLen == 0) return;
            }
            if (clientAddr) {
                sendto(_udpServerFd, _workBuf, respLen, 0,
                       (const struct sockaddr*)clientAddr, sizeof(*clientAddr));
            }
        } else if (_tcpClients && tcpIndex >= 0 && tcpIndex < MAX_TCP_CLIENTS) {
            sendTcpReply(tcpIndex, _tcpClients[tcpIndex].generation, _workBuf, respLen);
        }
    };

    // Non-standard opcodes -> NOTIMP (RCODE=4)
    if (((flags >> 11) & 0x0F) != 0) {
        size_t errLen = DnsProtocol::buildErrorResponse(queryBuf, queryLen, _workBuf, WORK_BUF_SIZE, 4);
        sendLocalReply(errLen);
        return true;
    }

    // Must have exactly 1 question -> FORMERR (RCODE=1)
    if (ntohs(hdr->qdcount) != 1) {
        size_t errLen = DnsProtocol::buildErrorResponse(queryBuf, queryLen, _workBuf, WORK_BUF_SIZE, 1);
        sendLocalReply(errLen);
        return true;
    }

    char domain[254];
    size_t qnameEnd = DnsProtocol::parseQName(
        queryBuf, queryLen, sizeof(DnsHeader), domain, sizeof(domain), false);
    if (qnameEnd == 0 || queryLen - qnameEnd < 4) {
        size_t errLen = DnsProtocol::buildErrorResponse(queryBuf, queryLen, _workBuf, WORK_BUF_SIZE, 1);
        sendLocalReply(errLen);
        return true;
    }

    uint16_t qtype = (static_cast<uint16_t>(queryBuf[qnameEnd]) << 8) | queryBuf[qnameEnd + 1];
    uint16_t qclass = (static_cast<uint16_t>(queryBuf[qnameEnd + 2]) << 8) | queryBuf[qnameEnd + 3];
    size_t questionEndOffset = qnameEnd + 4;

    uint32_t clientIpVal = clientAddr ? clientAddr->sin_addr.s_addr : 0;
    uint64_t domainHash = fnv1a64(domain);

    // 1. Local Custom DNS Records (IN class)
    IPAddress customIp;
    if (qclass == 1 && StorageManager::instance().resolveCustomRecord(domain, customIp)) {
        if (qtype == DNS_TYPE_A) {
            size_t respLen = DnsProtocol::buildIpResponse(
                queryBuf, queryLen, questionEndOffset, customIp,
                _workBuf, WORK_BUF_SIZE, 60
            );
            if (respLen > 0) {
                sendLocalReply(respLen);
                StatsManager::instance().recordLocalDns(domain, qtype, clientIpVal);
            }
        } else {
            // Answer AAAA and other types for local records with NODATA (avoid :: or upstream leaks)
            size_t respLen = DnsProtocol::buildNodataResponse(
                queryBuf, queryLen, questionEndOffset, _workBuf, WORK_BUF_SIZE
            );
            if (respLen > 0) {
                sendLocalReply(respLen);
                StatsManager::instance().recordLocalDns(domain, qtype, clientIpVal);
            }
        }
        return true;
    }

    // 2. Travel Mode offline captive portal redirect
    if (WifiManager::instance().isTravelMode() && !WifiManager::instance().isConnected()) {
        if (qclass == 1 && qtype == DNS_TYPE_A) {
            size_t respLen = DnsProtocol::buildIpResponse(
                queryBuf, queryLen, questionEndOffset, WifiManager::instance().getApIP(),
                _workBuf, WORK_BUF_SIZE, 5
            );
            sendLocalReply(respLen);
        } else {
            size_t respLen = DnsProtocol::buildNodataResponse(
                queryBuf, queryLen, questionEndOffset, _workBuf, WORK_BUF_SIZE
            );
            sendLocalReply(respLen);
        }
        return true;
    }

    // 3. Blocklist check (IN class)
    if (qclass == 1 && BlocklistManager::instance().isDomainBlocked(domain, domainHash)) {
        size_t respLen = DnsProtocol::buildBlockedResponse(
            queryBuf, queryLen, questionEndOffset, qtype,
            _workBuf, WORK_BUF_SIZE, DNS_BLOCKED_TTL_SEC
        );
        if (respLen > 0) {
            sendLocalReply(respLen);
            StatsManager::instance().recordBlocked(domain, qtype, clientIpVal);
            triggerLedPulse();
        }
        return true;
    }

    // 4. LRU Cache lookup (keyed on domain, qtype, qclass, RD/CD/DO)
    uint16_t txId = (static_cast<uint16_t>(queryBuf[0]) << 8) | queryBuf[1];
    size_t cachedLen = DnsCache::instance().get(
        domain, domainHash, qtype, qclass, txId, _workBuf, WORK_BUF_SIZE, cacheFlags);
    if (cachedLen > 0) {
        sendLocalReply(cachedLen);
        StatsManager::instance().recordCacheHit(domain, qtype, clientIpVal);
        return true;
    }

    // 5. Dampen UDP ANY queries before forwarding upstream
    if (!isTcp && qtype == DNS_TYPE_ANY && !allowUdpRate(clientIpVal, 3000)) {
        return true;
    }

    // 6. Forward asynchronously to upstream
    if (!isTcp) {
        if (queryLen > UpstreamManager::UDP_SAFE_MAX) {
            size_t errLen = DnsProtocol::buildErrorResponse(queryBuf, queryLen, _workBuf, WORK_BUF_SIZE, 1);
            sendLocalReply(errLen);
            return true;
        }
        bool forwarded = UpstreamManager::instance().forwardQuery(
            queryBuf, queryLen, domain, qtype, domainHash, clientAddr,
            false, -1, qclass, 0, cacheFlags, clientUdpMax, hasOpt);
        if (!forwarded) {
            size_t sfLen = DnsProtocol::buildServFailResponse(queryBuf, queryLen, _workBuf, WORK_BUF_SIZE);
            sendLocalReply(sfLen);
        }
        return true;
    }

    TcpClientState& c = _tcpClients[tcpIndex];
    if (queryLen > UpstreamManager::MAX_QUERY_SIZE) {
        size_t sfLen = DnsProtocol::buildServFailResponse(queryBuf, queryLen, _workBuf, WORK_BUF_SIZE);
        sendLocalReply(sfLen);
        return true;
    }

    c.awaitingUpstream = true;
    bool forwarded = UpstreamManager::instance().forwardQuery(
        queryBuf, queryLen, domain, qtype, domainHash, clientAddr,
        true, tcpIndex, qclass, c.generation, cacheFlags, clientUdpMax, hasOpt);
    if (!forwarded) {
        c.awaitingUpstream = false;
        size_t sfLen = DnsProtocol::buildServFailResponse(queryBuf, queryLen, _workBuf, WORK_BUF_SIZE);
        sendLocalReply(sfLen);
    }
    return true;
}

void DnsServer::handleUdpClientQuery() {
    if (!_udpRxBuf) return;
    for (int pkt = 0; pkt < 32; ++pkt) {
        struct sockaddr_in clientAddr;
        socklen_t clientLen = sizeof(clientAddr);

        ssize_t bytesRead = recvfrom(_udpServerFd, _udpRxBuf, UDP_RX_BUF_SIZE, 0,
                                     (struct sockaddr*)&clientAddr, &clientLen);
        if (bytesRead < 0) {
            break;
        }
        if (bytesRead < static_cast<ssize_t>(sizeof(DnsHeader)) ||
            bytesRead > static_cast<ssize_t>(UpstreamManager::UDP_SAFE_MAX)) {
            continue;
        }
        if (!isAllowedClient(clientAddr.sin_addr.s_addr)) {
            continue;
        }
        if (!allowUdpRate(clientAddr.sin_addr.s_addr, 1000)) {
            continue;
        }
        processClientQuery(_udpRxBuf, static_cast<size_t>(bytesRead), &clientAddr, false, -1);
    }
}

void DnsServer::closeTcpClient(int clientIndex) {
    if (!_tcpClients || clientIndex < 0 || clientIndex >= MAX_TCP_CLIENTS) return;
    TcpClientState& c = _tcpClients[clientIndex];
    if (c.fd >= 0) {
        close(c.fd);
        c.fd = -1;
    }
    c.clientIp = 0;
    c.generation++;
    c.awaitingUpstream = false;
    c.rxLen = 0;
    c.expectedLen = 0;
    c.txLen = 0;
    c.txSent = 0;
    c.lastActivityMs = 0;
}

void DnsServer::flushTcpClientWrite(int clientIndex) {
    if (!_tcpClients || clientIndex < 0 || clientIndex >= MAX_TCP_CLIENTS) return;
    TcpClientState& c = _tcpClients[clientIndex];
    while (c.fd >= 0 && c.txSent < c.txLen) {
        ssize_t n = send(c.fd, c.txBuf + c.txSent, c.txLen - c.txSent, 0);
        if (n > 0) {
            c.txSent += static_cast<size_t>(n);
            c.lastActivityMs = millis();
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return; // wait for writeFds in select()
        } else {
            closeTcpClient(clientIndex);
            return;
        }
    }
    if (c.fd >= 0 && c.txLen > 0 && c.txSent >= c.txLen) {
        c.txLen = 0;
        c.txSent = 0;
        c.lastActivityMs = millis();
    }
}

void DnsServer::handleTcpNewConnection() {
    struct sockaddr_in clientAddr;
    socklen_t clientLen = sizeof(clientAddr);

    int clientFd = accept(_tcpServerFd, (struct sockaddr*)&clientAddr, &clientLen);
    if (clientFd < 0) return;

    if (!isAllowedClient(clientAddr.sin_addr.s_addr)) {
        close(clientFd);
        return;
    }

    int flags = fcntl(clientFd, F_GETFL, 0);
    if (flags < 0 || fcntl(clientFd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(clientFd);
        return;
    }
    int one = 1;
    setsockopt(clientFd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    int perIpCount = 0;
    int freeSlot = -1;
    int oldestIdleSlot = -1;
    uint32_t now = millis();
    uint32_t oldestIdleAge = 0;

    for (int i = 0; i < MAX_TCP_CLIENTS; ++i) {
        const TcpClientState& c = _tcpClients[i];
        if (c.fd < 0) {
            if (freeSlot == -1) freeSlot = i;
        } else {
            if (c.clientIp == clientAddr.sin_addr.s_addr) {
                perIpCount++;
            }
            if (!c.awaitingUpstream && c.txLen == 0) {
                uint32_t age = now - c.lastActivityMs;
                if (oldestIdleSlot == -1 || age >= oldestIdleAge) {
                    oldestIdleAge = age;
                    oldestIdleSlot = i;
                }
            }
        }
    }

    if (perIpCount >= MAX_TCP_CLIENTS_PER_IP) {
        close(clientFd);
        return;
    }

    if (freeSlot == -1) {
        if (oldestIdleSlot >= 0) {
            closeTcpClient(oldestIdleSlot);
            freeSlot = oldestIdleSlot;
        } else {
            close(clientFd);
            return;
        }
    }

    TcpClientState& c = _tcpClients[freeSlot];
    c.fd = clientFd;
    c.clientIp = clientAddr.sin_addr.s_addr;
    c.generation++;
    if (c.generation == 0) c.generation = 1;
    c.lastActivityMs = now;
    c.awaitingUpstream = false;
    c.rxLen = 0;
    c.expectedLen = 0;
    c.txLen = 0;
    c.txSent = 0;
}

void DnsServer::processTcpRxBuffer(int clientIndex, bool peerEof) {
    if (!_tcpClients) return;
    TcpClientState& c = _tcpClients[clientIndex];

    for (int batch = 0; batch < 4; ++batch) {
        if (c.fd < 0 || c.txLen > 0 || c.awaitingUpstream) break;

        if (c.rxLen < 2) {
            if (peerEof) closeTcpClient(clientIndex);
            break;
        }

        if (c.expectedLen == 0) {
            c.expectedLen = (static_cast<uint16_t>(c.rxBuf[0]) << 8) | c.rxBuf[1];
            if (c.expectedLen < sizeof(DnsHeader) || c.expectedLen > 1500) {
                closeTcpClient(clientIndex);
                break;
            }
        }

        size_t frameLen = 2 + static_cast<size_t>(c.expectedLen);
        if (c.rxLen < frameLen) {
            if (peerEof) closeTcpClient(clientIndex);
            break; // Wait for remainder of framed query
        }

        struct sockaddr_in peerAddr;
        socklen_t peerLen = sizeof(peerAddr);
        memset(&peerAddr, 0, sizeof(peerAddr));
        getpeername(c.fd, (struct sockaddr*)&peerAddr, &peerLen);

        uint16_t queryLen = c.expectedLen;
        bool ok = processClientQuery(c.rxBuf + 2, queryLen, &peerAddr, true, clientIndex);
        if (!ok || c.fd < 0) {
            if (c.fd >= 0) closeTcpClient(clientIndex);
            break;
        }

        size_t rem = c.rxLen - frameLen;
        if (rem > 0) {
            memmove(c.rxBuf, c.rxBuf + frameLen, rem);
        }
        c.rxLen = rem;
        c.expectedLen = 0;
    }
}

void DnsServer::handleTcpClientData(int clientIndex) {
    if (!_tcpClients) return;
    TcpClientState& c = _tcpClients[clientIndex];
    if (c.fd < 0 || c.txLen > 0 || c.awaitingUpstream) return;

    bool peerEof = false;
    while (c.rxLen < sizeof(c.rxBuf)) {
        ssize_t n = recv(c.fd, c.rxBuf + c.rxLen, sizeof(c.rxBuf) - c.rxLen, 0);
        if (n == 0) {
            peerEof = true;
            break;
        }
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            closeTcpClient(clientIndex);
            return;
        }
        c.rxLen += static_cast<size_t>(n);
        c.lastActivityMs = millis();
    }

    processTcpRxBuffer(clientIndex, peerEof);
}

void DnsServer::runServerTask() {
    Serial.println("[DNS] DNS task running on Core 1.");

    // Register this FreeRTOS task with hardware watchdog
    esp_task_wdt_add(NULL);

    while (_running.load()) {
        esp_task_wdt_reset();

        // Reap idle TCP clients so stale slots cannot starve port 53 TCP
        uint32_t now = millis();
        if (_tcpClients) {
            for (int i = 0; i < MAX_TCP_CLIENTS; ++i) {
                if (_tcpClients[i].fd >= 0 && (now - _tcpClients[i].lastActivityMs >= TCP_CLIENT_IDLE_MS)) {
                    closeTcpClient(i);
                }
            }
        }

        fd_set readFds;
        fd_set writeFds;
        FD_ZERO(&readFds);
        FD_ZERO(&writeFds);

        int maxFd = -1;
        bool hasWriteFds = false;

        if (_udpServerFd >= 0) {
            FD_SET(_udpServerFd, &readFds);
            if (_udpServerFd > maxFd) maxFd = _udpServerFd;
        }

        if (_tcpServerFd >= 0) {
            FD_SET(_tcpServerFd, &readFds);
            if (_tcpServerFd > maxFd) maxFd = _tcpServerFd;
        }

        UpstreamManager::instance().prepareSelect(readFds, writeFds, maxFd, hasWriteFds);

        if (_tcpClients) {
            for (int i = 0; i < MAX_TCP_CLIENTS; ++i) {
                int fd = _tcpClients[i].fd;
                if (fd >= 0) {
                    if (_tcpClients[i].txLen > 0 && _tcpClients[i].txSent < _tcpClients[i].txLen) {
                        FD_SET(fd, &writeFds);
                        hasWriteFds = true;
                        if (fd > maxFd) maxFd = fd;
                    } else if (!_tcpClients[i].awaitingUpstream && _tcpClients[i].txLen == 0) {
                        FD_SET(fd, &readFds);
                        if (fd > maxFd) maxFd = fd;
                    }
                }
            }
        }

        // TLS replies arrive through a queue, not a socket, so poll more often while some are due
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = DotClient::instance().busy() ? 5000 : 20000;

        int activity = select(maxFd + 1, &readFds, hasWriteFds ? &writeFds : nullptr, nullptr, &tv);

        if (activity > 0) {
            if (_udpServerFd >= 0 && FD_ISSET(_udpServerFd, &readFds)) {
                handleUdpClientQuery();
            }

            UpstreamManager::instance().handleSelectEvents(readFds, writeFds, _udpServerFd);

            if (_tcpServerFd >= 0 && FD_ISSET(_tcpServerFd, &readFds)) {
                handleTcpNewConnection();
            }

            if (_tcpClients) {
                for (int i = 0; i < MAX_TCP_CLIENTS; ++i) {
                    int fd = _tcpClients[i].fd;
                    if (fd < 0) continue;
                    if (hasWriteFds && FD_ISSET(fd, &writeFds)) {
                        flushTcpClientWrite(i);
                        fd = _tcpClients[i].fd;
                    }
                    if (fd >= 0 && FD_ISSET(fd, &readFds)) {
                        handleTcpClientData(i);
                    }
                }
            }
        } else {
            UpstreamManager::instance().handleUpstreamReplies(_udpServerFd);
        }

        // Process any buffered pipelined TCP queries left over from previous frames
        if (_tcpClients) {
            for (int i = 0; i < MAX_TCP_CLIENTS; ++i) {
                if (_tcpClients[i].fd >= 0 && !_tcpClients[i].awaitingUpstream &&
                    _tcpClients[i].txLen == 0 && _tcpClients[i].rxLen >= 2) {
                    processTcpRxBuffer(i, false);
                }
            }
        }

        // Replies that came back over DNS-over-TLS (and instant fallback for dropped DoT items)
        UpstreamManager::instance().handleTlsReplies(_udpServerFd);

        // Check upstream timeouts & retry failover
        UpstreamManager::instance().checkTimeouts(_udpServerFd);

        // Update LED pulse state
        updateLedState();
    }

    esp_task_wdt_delete(NULL);
}
