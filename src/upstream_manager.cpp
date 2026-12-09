#include "upstream_manager.h"
#include "dns_protocol.h"
#include "dns_cache.h"
#include "dns_server.h"
#include "blocklist_manager.h"
#include "stats_manager.h"
#include "time_utils.h"
#include "fnv1a.h"
#include "dot_client.h"
#include <esp_heap_caps.h>
#include <esp_random.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <strings.h>

static const uint32_t SOCKET_REBIND_INTERVAL_MS = 60000UL;
static const uint32_t SOCKET_DRAIN_WINDOW_MS = 3500UL;
static const uint32_t PRIMARY_BREAKER_THRESHOLD = 3;
static const uint32_t PRIMARY_BREAKER_COOLDOWN_MS = 60000UL;

namespace {

void sendUdpBytes(int serverUdpSock, int serverUdp6Sock, const DnsClientEndpoint& ep, const uint8_t* buf, size_t len) {
    if (ep.portNet == 0 || !buf || len == 0) return;
    if (ep.isIpv6()) {
        if (serverUdp6Sock < 0) return;
        struct sockaddr_in6 dst6;
        memset(&dst6, 0, sizeof(dst6));
        dst6.sin6_family = AF_INET6;
        dst6.sin6_port = ep.portNet;
        dst6.sin6_scope_id = ep.scopeId;
        memcpy(dst6.sin6_addr.s6_addr, ep.key.bytes, 16);
        sendto(serverUdp6Sock, buf, len, 0, reinterpret_cast<struct sockaddr*>(&dst6), sizeof(dst6));
        return;
    }
    if (serverUdpSock < 0 || ep.key.v4Net() == 0) return;
    struct sockaddr_in clientAddr;
    memset(&clientAddr, 0, sizeof(clientAddr));
    clientAddr.sin_family = AF_INET;
    clientAddr.sin_addr.s_addr = ep.key.v4Net();
    clientAddr.sin_port = ep.portNet;
    sendto(serverUdpSock, buf, len, 0, reinterpret_cast<struct sockaddr*>(&clientAddr), sizeof(clientAddr));
}

bool inspectAnswerCnameBlocked(const uint8_t* packet, size_t len) {
    size_t offset = 0;
    if (!DnsProtocol::skipSingleQuestion(packet, len, offset)) return false;

    const DnsHeader* hdr = reinterpret_cast<const DnsHeader*>(packet);
    uint16_t ancount = ntohs(hdr->ancount);
    char cnameTarget[254];

    for (uint16_t i = 0; i < ancount; ++i) {
        size_t hdrOff = 0;
        uint16_t type = 0, rrClass = 0, rdlen = 0;
        uint32_t ttl = 0;
        if (!DnsProtocol::parseNextRr(packet, len, offset, hdrOff, type, rrClass, ttl, rdlen)) {
            return false;
        }
        if (type == DNS_TYPE_CNAME && rrClass == 1) {
            size_t rdataStart = hdrOff + 10;
            size_t cnameEnd = DnsProtocol::parseQName(
                packet, rdataStart + rdlen, rdataStart, cnameTarget, sizeof(cnameTarget));
            if (cnameEnd != 0 && cnameTarget[0] != '\0') {
                if (BlocklistManager::instance().isDomainBlocked(cnameTarget, fnv1a64(cnameTarget))) {
                    return true;
                }
            }
        }
    }
    return false;
}

} // namespace

UpstreamManager& UpstreamManager::instance() {
    static UpstreamManager inst;
    return inst;
}

UpstreamManager::UpstreamManager() {
    _addrMutex = xSemaphoreCreateMutex();
    memset(&_primaryAddr, 0, sizeof(_primaryAddr));
    memset(&_fallbackAddr, 0, sizeof(_fallbackAddr));
}

UpstreamManager::~UpstreamManager() {
    closeDrainingSocket();
    if (_upstreamSock >= 0) {
        close(_upstreamSock);
        _upstreamSock = -1;
    }
    if (_tcpConns) {
        for (int i = 0; i < MAX_UPSTREAM_TCP; ++i) {
            if (_tcpConns[i].fd >= 0) close(_tcpConns[i].fd);
        }
        heap_caps_free(_tcpConns);
        _tcpConns = nullptr;
    }
    if (_waiters) {
        heap_caps_free(_waiters);
        _waiters = nullptr;
    }
    if (_slots) {
        heap_caps_free(_slots);
        _slots = nullptr;
    }
    if (_replyBuf) {
        heap_caps_free(_replyBuf);
        _replyBuf = nullptr;
    }
    if (_addrMutex) {
        vSemaphoreDelete(_addrMutex);
        _addrMutex = nullptr;
    }
}

void UpstreamManager::closeDrainingSocket() {
    if (_drainingSock >= 0) {
        close(_drainingSock);
        _drainingSock = -1;
        _drainingCloseAtMs = 0;
    }
}

bool UpstreamManager::openUpstreamSocket(bool keepOldDraining) {
    int newSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (newSock < 0) {
        Serial.println("[Upstream] Failed to create upstream UDP socket!");
        return false;
    }

    int flags = fcntl(newSock, F_GETFL, 0);
    if (flags < 0 || fcntl(newSock, F_SETFL, flags | O_NONBLOCK) < 0) {
        Serial.println("[Upstream] Failed to set upstream socket non-blocking!");
        close(newSock);
        return false;
    }

    struct sockaddr_in bindAddr;
    memset(&bindAddr, 0, sizeof(bindAddr));
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_addr.s_addr = htonl(INADDR_ANY);
    bindAddr.sin_port = htons(0);

    if (bind(newSock, (struct sockaddr*)&bindAddr, sizeof(bindAddr)) < 0) {
        Serial.println("[Upstream] Failed to bind upstream UDP socket!");
        close(newSock);
        return false;
    }

    if (_upstreamSock >= 0) {
        if (keepOldDraining) {
            closeDrainingSocket();
            _drainingSock = _upstreamSock;
            uint32_t closeAt = millis() + SOCKET_DRAIN_WINDOW_MS;
            _drainingCloseAtMs = (closeAt == 0) ? 1 : closeAt;
        } else {
            close(_upstreamSock);
        }
    }
    _upstreamSock = newSock;
    _lastRebindMs = millis();
    _consecutiveUdpErrors = 0;
    return true;
}

bool UpstreamManager::begin(const char* primaryIp, const char* fallbackIp) {
    if (!_slots) {
        _slots = static_cast<TransactionSlot*>(
            heap_caps_calloc(MAX_IN_FLIGHT_QUERIES, sizeof(TransactionSlot), MALLOC_CAP_SPIRAM));
        if (!_slots) {
            _slots = static_cast<TransactionSlot*>(calloc(MAX_IN_FLIGHT_QUERIES, sizeof(TransactionSlot)));
        }
    }
    if (!_waiters) {
        size_t waiterCount = static_cast<size_t>(MAX_IN_FLIGHT_QUERIES) * MAX_WAITERS_PER_SLOT;
        _waiters = static_cast<CoalescedWaiter*>(
            heap_caps_calloc(waiterCount, sizeof(CoalescedWaiter), MALLOC_CAP_SPIRAM));
        if (!_waiters) {
            _waiters = static_cast<CoalescedWaiter*>(calloc(waiterCount, sizeof(CoalescedWaiter)));
        }
    }
    if (!_tcpConns) {
        _tcpConns = static_cast<UpstreamTcpConn*>(
            heap_caps_calloc(MAX_UPSTREAM_TCP, sizeof(UpstreamTcpConn), MALLOC_CAP_SPIRAM));
        if (!_tcpConns) {
            _tcpConns = static_cast<UpstreamTcpConn*>(calloc(MAX_UPSTREAM_TCP, sizeof(UpstreamTcpConn)));
        }
        if (_tcpConns) {
            for (int i = 0; i < MAX_UPSTREAM_TCP; ++i) {
                _tcpConns[i].fd = -1;
                _tcpConns[i].slot_idx = -1;
            }
        }
    }
    if (!_replyBuf) {
        _replyBuf = static_cast<uint8_t*>(heap_caps_malloc(REPLY_BUF_SIZE + 1, MALLOC_CAP_SPIRAM));
        if (!_replyBuf) _replyBuf = static_cast<uint8_t*>(malloc(REPLY_BUF_SIZE + 1));
    }
    if (!_addrMutex || !_slots || !_waiters || !_tcpConns || !_replyBuf) {
        Serial.println("[Upstream] Failed to allocate upstream buffers!");
        return false;
    }

    updateResolvers(primaryIp, fallbackIp);

    if (!openUpstreamSocket(false)) {
        return false;
    }

    Serial.println("[Upstream] Upstream manager ready.");
    return true;
}

void UpstreamManager::updateResolvers(const char* primaryIp, const char* fallbackIp) {
    const char* pStr = (primaryIp && primaryIp[0]) ? primaryIp : UPSTREAM_PRIMARY_IP;
    const char* fStr = (fallbackIp && fallbackIp[0]) ? fallbackIp : UPSTREAM_FALLBACK_IP;

    struct sockaddr_in newPrimary;
    struct sockaddr_in newFallback;
    memset(&newPrimary, 0, sizeof(newPrimary));
    memset(&newFallback, 0, sizeof(newFallback));
    newPrimary.sin_family = AF_INET;
    newPrimary.sin_port = htons(UPSTREAM_PORT);
    newFallback.sin_family = AF_INET;
    newFallback.sin_port = htons(UPSTREAM_PORT);

    if (inet_pton(AF_INET, pStr, &newPrimary.sin_addr) != 1) {
        Serial.printf("[Upstream] Invalid primary IP '%s', keeping default %s\n", pStr, UPSTREAM_PRIMARY_IP);
        inet_pton(AF_INET, UPSTREAM_PRIMARY_IP, &newPrimary.sin_addr);
        pStr = UPSTREAM_PRIMARY_IP;
    }
    if (inet_pton(AF_INET, fStr, &newFallback.sin_addr) != 1) {
        Serial.printf("[Upstream] Invalid fallback IP '%s', keeping default %s\n", fStr, UPSTREAM_FALLBACK_IP);
        inet_pton(AF_INET, UPSTREAM_FALLBACK_IP, &newFallback.sin_addr);
        fStr = UPSTREAM_FALLBACK_IP;
    }

    bool changed = false;
    if (_addrMutex) xSemaphoreTake(_addrMutex, portMAX_DELAY);
    if (_resolversInitialized) {
        changed = (_primaryAddr.sin_addr.s_addr != newPrimary.sin_addr.s_addr) ||
                  (_fallbackAddr.sin_addr.s_addr != newFallback.sin_addr.s_addr);
    }
    _primaryAddr = newPrimary;
    _fallbackAddr = newFallback;
    _resolversInitialized = true;
    if (_addrMutex) xSemaphoreGive(_addrMutex);

    _primaryConsecutiveTimeouts = 0;
    _primaryTripped = false;
    _primaryTrippedUntilMs = 0;

    if (changed) {
        DnsCache::instance().clear();
    }

    Serial.printf("[Upstream] Resolvers set to Primary: %s, Fallback: %s\n", pStr, fStr);
}

void UpstreamManager::clearWaiters(int slotIdx) {
    if (!_waiters || slotIdx < 0 || slotIdx >= MAX_IN_FLIGHT_QUERIES) return;
    int base = slotIdx * MAX_WAITERS_PER_SLOT;
    for (int w = 0; w < MAX_WAITERS_PER_SLOT; ++w) {
        _waiters[base + w].in_use = false;
    }
}

void UpstreamManager::closeUpstreamTcpConn(int connIdx) {
    if (!_tcpConns || connIdx < 0 || connIdx >= MAX_UPSTREAM_TCP) return;
    UpstreamTcpConn& c = _tcpConns[connIdx];
    if (c.fd >= 0) {
        close(c.fd);
        c.fd = -1;
    }
    c.slot_idx = -1;
    c.state = UpstreamTcpConn::IDLE;
    c.tx_len = 0;
    c.tx_sent = 0;
    c.rx_len = 0;
    c.expected_len = 0;
}

void UpstreamManager::cleanupUpstreamTcpForSlot(int slotIdx) {
    if (!_tcpConns || slotIdx < 0) return;
    for (int i = 0; i < MAX_UPSTREAM_TCP; ++i) {
        if (_tcpConns[i].fd >= 0 && _tcpConns[i].slot_idx == slotIdx) {
            closeUpstreamTcpConn(i);
        }
    }
    if (_slots && slotIdx < MAX_IN_FLIGHT_QUERIES) {
        _slots[slotIdx].via_upstream_tcp = false;
    }
}

bool UpstreamManager::startUpstreamTcp(int slotIdx, uint32_t resolverIp) {
    if (!_tcpConns || !_slots || slotIdx < 0 || slotIdx >= MAX_IN_FLIGHT_QUERIES) return false;
    TransactionSlot& slot = _slots[slotIdx];
    if (slot.query_len < sizeof(DnsHeader) || slot.query_len > MAX_QUERY_SIZE) return false;

    int freeConn = -1;
    for (int i = 0; i < MAX_UPSTREAM_TCP; ++i) {
        if (_tcpConns[i].state == UpstreamTcpConn::IDLE && _tcpConns[i].fd < 0) {
            freeConn = i;
            break;
        }
    }
    if (freeConn == -1) return false;

    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return false;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(fd);
        return false;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = resolverIp;
    dst.sin_port = htons(UPSTREAM_PORT);

    int rc = connect(fd, (struct sockaddr*)&dst, sizeof(dst));
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return false;
    }

    UpstreamTcpConn& c = _tcpConns[freeConn];
    c.fd = fd;
    c.slot_idx = slotIdx;
    c.state = (rc == 0) ? UpstreamTcpConn::WRITING : UpstreamTcpConn::CONNECTING;
    c.server_ip = resolverIp;
    c.started_ms = millis();
    c.tx_buf[0] = static_cast<uint8_t>((slot.query_len >> 8) & 0xFF);
    c.tx_buf[1] = static_cast<uint8_t>(slot.query_len & 0xFF);
    memcpy(c.tx_buf + 2, slot.query_copy, slot.query_len);
    c.tx_len = 2 + slot.query_len;
    c.tx_sent = 0;
    c.rx_len = 0;
    c.expected_len = 0;

    slot.via_upstream_tcp = true;
    slot.sent_millis = millis();
    return true;
}

void UpstreamManager::sendToWaiters(int slotIdx, uint8_t* buffer, size_t len, int serverUdpSock, bool isBlocked) {
    TransactionSlot& slot = _slots[slotIdx];
    const size_t fullLen = len;
    auto recordStat = [&](const ClientIpKey& clientKey) {
        if (isBlocked) {
            StatsManager::instance().recordBlocked(slot.domain, slot.qtype, clientKey);
        } else {
            StatsManager::instance().recordForwarded(slot.domain, slot.qtype, clientKey);
        }
    };

    // Pass 1: TCP waiters and UDP waiters whose buffer fits fullLen
    auto sendFull = [&](const DnsClientEndpoint& ep, uint16_t txId, bool isTcp,
                        int tcpIndex, uint32_t tcpGen) {
        buffer[0] = static_cast<uint8_t>((txId >> 8) & 0xFF);
        buffer[1] = static_cast<uint8_t>(txId & 0xFF);
        if (!isTcp) {
            sendUdpBytes(serverUdpSock, _serverUdp6Sock, ep, buffer, fullLen);
        } else {
            DnsServer::instance().sendTcpReply(tcpIndex, tcpGen, buffer, fullLen);
        }
        recordStat(ep.key);
    };

    if (slot.is_tcp || fullLen <= slot.client_udp_max) {
        sendFull(slot.client, slot.client_tx_id,
                 slot.is_tcp, slot.tcp_client_fd, slot.tcp_gen);
    }
    int base = slotIdx * MAX_WAITERS_PER_SLOT;
    for (int w = 0; w < MAX_WAITERS_PER_SLOT; ++w) {
        const CoalescedWaiter& cw = _waiters[base + w];
        if (!cw.in_use) continue;
        if (cw.is_tcp || fullLen <= cw.client_udp_max) {
            sendFull(cw.client, cw.client_tx_id,
                     cw.is_tcp, cw.tcp_index, cw.tcp_gen);
        }
    }

    // Pass 2: Any UDP waiters whose buffer is smaller than fullLen receive a TC=1 reply
    size_t truncLen = 0;
    auto sendTruncated = [&](const DnsClientEndpoint& ep, uint16_t txId) {
        if (truncLen == 0) {
            truncLen = DnsProtocol::truncateToQuestion(buffer, fullLen);
            if (truncLen == 0) return;
        }
        buffer[0] = static_cast<uint8_t>((txId >> 8) & 0xFF);
        buffer[1] = static_cast<uint8_t>(txId & 0xFF);
        sendUdpBytes(serverUdpSock, _serverUdp6Sock, ep, buffer, truncLen);
        recordStat(ep.key);
    };

    if (!slot.is_tcp && fullLen > slot.client_udp_max) {
        sendTruncated(slot.client, slot.client_tx_id);
    }
    for (int w = 0; w < MAX_WAITERS_PER_SLOT; ++w) {
        const CoalescedWaiter& cw = _waiters[base + w];
        if (!cw.in_use) continue;
        if (!cw.is_tcp && fullLen > cw.client_udp_max) {
            sendTruncated(cw.client, cw.client_tx_id);
        }
    }
}

void UpstreamManager::sendServFailToSlot(int slotIdx, int serverUdpSock) {
    TransactionSlot& slot = _slots[slotIdx];
    uint8_t sfBuf[512];
    size_t sfLen = DnsProtocol::buildServFailResponse(slot.query_copy, slot.query_len, sfBuf, sizeof(sfBuf));
    if (sfLen < sizeof(DnsHeader)) {
        if (slot.query_len < sizeof(DnsHeader)) return;
        memcpy(sfBuf, slot.query_copy, sizeof(DnsHeader));
        DnsHeader* hdr = reinterpret_cast<DnsHeader*>(sfBuf);
        uint16_t qFlags = ntohs(hdr->flags);
        hdr->flags = htons(static_cast<uint16_t>(0x8082 | (qFlags & 0x0100)));
        hdr->qdcount = 0;
        hdr->ancount = 0;
        hdr->nscount = 0;
        hdr->arcount = 0;
        sfLen = sizeof(DnsHeader);
    }

    auto sendOne = [&](const DnsClientEndpoint& ep, uint16_t txId, bool isTcp, int tcpIdx, uint32_t tcpGen) {
        sfBuf[0] = static_cast<uint8_t>((txId >> 8) & 0xFF);
        sfBuf[1] = static_cast<uint8_t>(txId & 0xFF);
        if (!isTcp) {
            sendUdpBytes(serverUdpSock, _serverUdp6Sock, ep, sfBuf, sfLen);
        } else {
            DnsServer::instance().sendTcpReply(tcpIdx, tcpGen, sfBuf, sfLen);
        }
    };

    sendOne(slot.client, slot.client_tx_id, slot.is_tcp, slot.tcp_client_fd, slot.tcp_gen);
    if (_waiters) {
        int base = slotIdx * MAX_WAITERS_PER_SLOT;
        for (int w = 0; w < MAX_WAITERS_PER_SLOT; ++w) {
            const CoalescedWaiter& cw = _waiters[base + w];
            if (!cw.in_use) continue;
            sendOne(cw.client, cw.client_tx_id, cw.is_tcp, cw.tcp_index, cw.tcp_gen);
        }
    }
}

void UpstreamManager::recordPrimaryFailure(uint32_t now) {
    struct sockaddr_in primaryAddr, fallbackAddr;
    xSemaphoreTake(_addrMutex, portMAX_DELAY);
    primaryAddr = _primaryAddr;
    fallbackAddr = _fallbackAddr;
    xSemaphoreGive(_addrMutex);

    if (primaryAddr.sin_addr.s_addr == fallbackAddr.sin_addr.s_addr) return;
    _primaryConsecutiveTimeouts++;
    if (_primaryConsecutiveTimeouts >= PRIMARY_BREAKER_THRESHOLD) {
        _primaryTripped = true;
        uint32_t until = now + PRIMARY_BREAKER_COOLDOWN_MS;
        _primaryTrippedUntilMs = (until == 0) ? 1 : until;
    }
}

bool UpstreamManager::shouldProbePrimary(uint32_t now) {
    if (!_primaryTripped) return true;
    if (millisReached(now, _primaryTrippedUntilMs)) {
        // Allow one half-open probe and extend cooldown so concurrent queries don't stampede
        uint32_t until = now + PRIMARY_BREAKER_COOLDOWN_MS;
        _primaryTrippedUntilMs = (until == 0) ? 1 : until;
        return true;
    }
    return false;
}

bool UpstreamManager::sendPlainUdpForSlot(TransactionSlot& slot,
                                          const struct sockaddr_in& primaryAddr,
                                          const struct sockaddr_in& fallbackAddr,
                                          bool allowPrimary, uint32_t now) {
    if (allowPrimary) {
        slot.upstream_index = 0;
        ssize_t sent = sendto(_upstreamSock, slot.query_copy, slot.query_len, 0,
                              (const struct sockaddr*)&primaryAddr, sizeof(primaryAddr));
        if (sent >= 0) {
            _consecutiveUdpErrors = 0;
            return true;
        }
        _consecutiveUdpErrors++;
        recordPrimaryFailure(now);
    }

    slot.upstream_index = 1;
    ssize_t sent = sendto(_upstreamSock, slot.query_copy, slot.query_len, 0,
                          (const struct sockaddr*)&fallbackAddr, sizeof(fallbackAddr));
    if (sent >= 0) {
        _consecutiveUdpErrors = 0;
        return true;
    }
    _consecutiveUdpErrors++;
    return false;
}

void UpstreamManager::fallbackSlotFromTls(int slotIdx, int serverUdpSock, uint32_t now,
                                          const struct sockaddr_in& primaryAddr,
                                          const struct sockaddr_in& fallbackAddr) {
    TransactionSlot& slot = _slots[slotIdx];
    slot.via_tls = false;
    slot.sent_millis = now;
    DotClient::instance().noteFallback();

    bool allowPrimary = shouldProbePrimary(now);
    if (!sendPlainUdpForSlot(slot, primaryAddr, fallbackAddr, allowPrimary, now)) {
        sendServFailToSlot(slotIdx, serverUdpSock);
        clearWaiters(slotIdx);
        slot.in_use = false;
    }
}

bool UpstreamManager::forwardQuery(const uint8_t* query, size_t queryLen,
                                   const char* domain, uint16_t qtype, uint64_t domainHash,
                                   const DnsClientEndpoint* clientEndpoint,
                                   bool isTcp, int tcpFd, uint16_t qclass,
                                   uint32_t tcpGen, uint8_t cacheFlags,
                                   uint16_t clientUdpMax, bool hasOpt) {
    if (_upstreamSock < 0 || !_slots || !_waiters || !query ||
        queryLen < sizeof(DnsHeader) || queryLen > MAX_QUERY_SIZE) {
        return false;
    }

    uint16_t clientTxId = (static_cast<uint16_t>(query[0]) << 8) | query[1];
    DnsClientEndpoint ep = clientEndpoint ? *clientEndpoint : DnsClientEndpoint::none();
    const char* domStr = domain ? domain : "";

    // 1. Coalesce identical in-flight queries (same domain, qtype, qclass, flags, EDNS presence)
    for (int i = 0; i < MAX_IN_FLIGHT_QUERIES; ++i) {
        const TransactionSlot& s = _slots[i];
        if (!s.in_use || s.domain_hash != domainHash || s.qtype != qtype ||
            s.qclass != qclass || s.cache_flags != cacheFlags || s.has_opt != hasOpt ||
            strcasecmp(s.domain, domStr) != 0) {
            continue;
        }

        // Deduplicate client retry of the exact same request
        if (s.client.key == ep.key && s.client.portNet == ep.portNet &&
            s.client_tx_id == clientTxId && s.is_tcp == isTcp &&
            (!isTcp || (s.tcp_client_fd == tcpFd && s.tcp_gen == tcpGen))) {
            return true;
        }
        int base = i * MAX_WAITERS_PER_SLOT;
        int freeWaiter = -1;
        for (int w = 0; w < MAX_WAITERS_PER_SLOT; ++w) {
            const CoalescedWaiter& cw = _waiters[base + w];
            if (cw.in_use) {
                if (cw.client.key == ep.key && cw.client.portNet == ep.portNet &&
                    cw.client_tx_id == clientTxId && cw.is_tcp == isTcp &&
                    (!isTcp || (cw.tcp_index == tcpFd && cw.tcp_gen == tcpGen))) {
                    return true;
                }
            } else if (freeWaiter == -1) {
                freeWaiter = w;
            }
        }
        if (freeWaiter != -1) {
            CoalescedWaiter& cw = _waiters[base + freeWaiter];
            cw.in_use = true;
            cw.client = ep;
            cw.client_tx_id = clientTxId;
            cw.client_udp_max = clientUdpMax;
            cw.is_tcp = isTcp;
            cw.tcp_index = tcpFd;
            cw.tcp_gen = tcpGen;
            return true;
        }
    }

    // 2. Find free transaction slot (enforcing per-client fairness before global eviction)
    int freeSlot = -1;
    uint32_t now = millis();
    int clientActiveCount = 0;
    uint32_t oldestClientAge = 0;
    int oldestClientIdx = -1;
    uint32_t oldestGlobalAge = 0;
    int oldestGlobalIdx = 0;

    for (int i = 0; i < MAX_IN_FLIGHT_QUERIES; ++i) {
        if (!_slots[i].in_use) {
            if (freeSlot == -1) freeSlot = i;
        } else {
            uint32_t age = now - _slots[i].sent_millis;
            if (age >= oldestGlobalAge) {
                oldestGlobalAge = age;
                oldestGlobalIdx = i;
            }
            if (!ep.key.isZero() && _slots[i].client.key == ep.key) {
                clientActiveCount++;
                if (oldestClientIdx == -1 || age >= oldestClientAge) {
                    oldestClientAge = age;
                    oldestClientIdx = i;
                }
            }
        }
    }

    if (!ep.key.isZero() && clientActiveCount >= MAX_PER_CLIENT_IN_FLIGHT && oldestClientIdx != -1) {
        freeSlot = oldestClientIdx;
    } else if (freeSlot == -1) {
        freeSlot = oldestGlobalIdx;
    }

    if (_slots[freeSlot].in_use) {
        sendServFailToSlot(freeSlot, _serverUdpSock);   // evicted: tell its clients now
        if (_slots[freeSlot].via_tls) {
            DotClient::instance().noteFallback();
        }
        if (_slots[freeSlot].via_upstream_tcp) {
            cleanupUpstreamTcpForSlot(freeSlot);
        }
        clearWaiters(freeSlot);
        _slots[freeSlot].in_use = false;
    }

    // 3. Unpredictable upstream ID to resist reply spoofing; linear probe guarantees 0 collisions
    uint16_t upstreamTxId = static_cast<uint16_t>(esp_random() & 0xFFFF);
    for (int attempt = 0; attempt < 8; ++attempt) {
        bool collides = false;
        for (int i = 0; i < MAX_IN_FLIGHT_QUERIES; ++i) {
            if (i != freeSlot && _slots[i].in_use && _slots[i].upstream_tx_id == upstreamTxId) {
                collides = true;
                break;
            }
        }
        if (!collides) break;
        upstreamTxId = static_cast<uint16_t>(esp_random() & 0xFFFF);
    }
    while (true) {
        bool collides = false;
        for (int i = 0; i < MAX_IN_FLIGHT_QUERIES; ++i) {
            if (i != freeSlot && _slots[i].in_use && _slots[i].upstream_tx_id == upstreamTxId) {
                collides = true;
                break;
            }
        }
        if (!collides) break;
        upstreamTxId++;
    }

    TransactionSlot& slot = _slots[freeSlot];
    slot.in_use = true;
    slot.client_tx_id = clientTxId;
    slot.client = ep;
    slot.upstream_tx_id = upstreamTxId;
    slot.sent_millis = now;
    slot.upstream_index = 0;
    strncpy(slot.domain, domStr, sizeof(slot.domain) - 1);
    slot.domain[sizeof(slot.domain) - 1] = '\0';
    slot.qtype = qtype;
    slot.qclass = qclass;
    slot.domain_hash = domainHash;
    slot.cache_flags = cacheFlags;
    slot.client_udp_max = clientUdpMax;
    slot.has_opt = hasOpt;
    slot.is_tcp = isTcp;
    slot.via_tls = false;
    slot.via_upstream_tcp = false;
    slot.tcp_client_fd = tcpFd;
    slot.tcp_gen = tcpGen;
    slot.tls_epoch = 0;

    memcpy(slot.query_copy, query, queryLen);
    slot.query_len = queryLen;

    // Rewrite transaction ID
    slot.query_copy[0] = static_cast<uint8_t>((upstreamTxId >> 8) & 0xFF);
    slot.query_copy[1] = static_cast<uint8_t>(upstreamTxId & 0xFF);

    // Cap the advertised EDNS buffer so plain-UDP replies arrive unfragmented
    DnsProtocol::clampEdnsUdpSize(slot.query_copy, queryLen, EDNS_UDP_SIZE);

    // Encrypted when possible (handed to the DoT task), else plain UDP
    uint32_t tlsEpoch = 0;
    if (DotClient::instance().submit(slot.query_copy, queryLen, &tlsEpoch)) {
        slot.via_tls = true;
        slot.tls_epoch = tlsEpoch;
        return true;
    }

    struct sockaddr_in primaryAddr, fallbackAddr;
    xSemaphoreTake(_addrMutex, portMAX_DELAY);
    primaryAddr = _primaryAddr;
    fallbackAddr = _fallbackAddr;
    xSemaphoreGive(_addrMutex);

    bool allowPrimary = shouldProbePrimary(now);
    if (!sendPlainUdpForSlot(slot, primaryAddr, fallbackAddr, allowPrimary, now)) {
        clearWaiters(freeSlot);
        slot.in_use = false;
        return false;
    }

    return true;
}

void UpstreamManager::prepareSelect(fd_set& readFds, fd_set& writeFds, int& maxFd, bool& hasWriteFds) {
    if (_upstreamSock >= 0) {
        FD_SET(_upstreamSock, &readFds);
        if (_upstreamSock > maxFd) maxFd = _upstreamSock;
    }
    if (_drainingSock >= 0) {
        FD_SET(_drainingSock, &readFds);
        if (_drainingSock > maxFd) maxFd = _drainingSock;
    }
    if (_tcpConns) {
        for (int i = 0; i < MAX_UPSTREAM_TCP; ++i) {
            int fd = _tcpConns[i].fd;
            if (fd < 0) continue;
            if (_tcpConns[i].state == UpstreamTcpConn::CONNECTING ||
                _tcpConns[i].state == UpstreamTcpConn::WRITING) {
                FD_SET(fd, &writeFds);
                hasWriteFds = true;
            } else if (_tcpConns[i].state == UpstreamTcpConn::READING) {
                FD_SET(fd, &readFds);
            }
            if (fd > maxFd) maxFd = fd;
        }
    }
}

void UpstreamManager::handleUpstreamTcpConn(int connIdx, bool canRead, bool canWrite, int serverUdpSock) {
    UpstreamTcpConn& c = _tcpConns[connIdx];
    int slotIdx = c.slot_idx;
    if (c.fd < 0 || slotIdx < 0 || slotIdx >= MAX_IN_FLIGHT_QUERIES || !_slots[slotIdx].in_use) {
        closeUpstreamTcpConn(connIdx);
        return;
    }

    auto failUpstreamTcp = [&]() {
        uint32_t now = millis();
        uint8_t prevIdx = _slots[slotIdx].upstream_index;
        closeUpstreamTcpConn(connIdx);
        _slots[slotIdx].via_upstream_tcp = false;
        if (prevIdx == 0) {
            recordPrimaryFailure(now);
            struct sockaddr_in primaryAddr, fallbackAddr;
            xSemaphoreTake(_addrMutex, portMAX_DELAY);
            primaryAddr = _primaryAddr;
            fallbackAddr = _fallbackAddr;
            xSemaphoreGive(_addrMutex);
            _slots[slotIdx].sent_millis = now;
            if (sendPlainUdpForSlot(_slots[slotIdx], primaryAddr, fallbackAddr, false, now)) {
                return;
            }
        }
        sendServFailToSlot(slotIdx, serverUdpSock);
        clearWaiters(slotIdx);
        _slots[slotIdx].in_use = false;
    };

    if (c.state == UpstreamTcpConn::CONNECTING && canWrite) {
        int soErr = 0;
        socklen_t errLen = sizeof(soErr);
        if (getsockopt(c.fd, SOL_SOCKET, SO_ERROR, &soErr, &errLen) < 0 || soErr != 0) {
            failUpstreamTcp();
            return;
        }
        c.state = UpstreamTcpConn::WRITING;
    }

    if (c.state == UpstreamTcpConn::WRITING && canWrite) {
        while (c.tx_sent < c.tx_len) {
            ssize_t n = send(c.fd, c.tx_buf + c.tx_sent, c.tx_len - c.tx_sent, 0);
            if (n > 0) {
                c.tx_sent += static_cast<size_t>(n);
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            } else {
                failUpstreamTcp();
                return;
            }
        }
        c.state = UpstreamTcpConn::READING;
    }

    if (c.state == UpstreamTcpConn::READING && canRead) {
        while (c.rx_len < sizeof(c.rx_buf)) {
            ssize_t n = recv(c.fd, c.rx_buf + c.rx_len, sizeof(c.rx_buf) - c.rx_len, 0);
            if (n == 0) {
                failUpstreamTcp();
                return;
            }
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                failUpstreamTcp();
                return;
            }
            c.rx_len += static_cast<size_t>(n);
            if (c.expected_len == 0 && c.rx_len >= 2) {
                c.expected_len = (static_cast<uint16_t>(c.rx_buf[0]) << 8) | c.rx_buf[1];
                if (c.expected_len < sizeof(DnsHeader) || c.expected_len > REPLY_BUF_SIZE) {
                    failUpstreamTcp();
                    return;
                }
            }
            if (c.expected_len > 0 && c.rx_len >= 2 + static_cast<size_t>(c.expected_len)) {
                size_t replyLen = c.expected_len;
                uint32_t srvIp = c.server_ip;
                memcpy(_replyBuf, c.rx_buf + 2, replyLen);
                closeUpstreamTcpConn(connIdx);
                processReply(_replyBuf, static_cast<ssize_t>(replyLen), serverUdpSock, false, srvIp);
                return;
            }
        }
    }
}

void UpstreamManager::handleSelectEvents(const fd_set& readFds, const fd_set& writeFds, int serverUdpSock) {
    if (_upstreamSock < 0 || !_replyBuf || !_slots) return;

    struct sockaddr_in primaryAddr, fallbackAddr;
    xSemaphoreTake(_addrMutex, portMAX_DELAY);
    primaryAddr = _primaryAddr;
    fallbackAddr = _fallbackAddr;
    xSemaphoreGive(_addrMutex);

    if (FD_ISSET(_upstreamSock, &readFds)) {
        drainUdpSocket(_upstreamSock, serverUdpSock, primaryAddr, fallbackAddr);
    }
    if (_drainingSock >= 0 && FD_ISSET(_drainingSock, &readFds)) {
        drainUdpSocket(_drainingSock, serverUdpSock, primaryAddr, fallbackAddr);
    }
    if (_tcpConns) {
        for (int i = 0; i < MAX_UPSTREAM_TCP; ++i) {
            int fd = _tcpConns[i].fd;
            if (fd < 0) continue;
            bool canR = FD_ISSET(fd, &readFds) != 0;
            bool canW = FD_ISSET(fd, &writeFds) != 0;
            if (canR || canW) {
                handleUpstreamTcpConn(i, canR, canW, serverUdpSock);
            }
        }
    }
}

void UpstreamManager::drainUdpSocket(int sock, int serverUdpSock,
                                     const struct sockaddr_in& primaryAddr,
                                     const struct sockaddr_in& fallbackAddr) {
    struct sockaddr_in fromAddr;
    while (true) {
        socklen_t fromLen = sizeof(fromAddr);
        ssize_t bytesRead = recvfrom(sock, _replyBuf, REPLY_BUF_SIZE + 1, 0,
                                     (struct sockaddr*)&fromAddr, &fromLen);
        if (bytesRead <= 0) {
            break;
        }
        if (bytesRead < static_cast<ssize_t>(sizeof(DnsHeader))) {
            continue;
        }

        if ((fromAddr.sin_addr.s_addr != primaryAddr.sin_addr.s_addr &&
             fromAddr.sin_addr.s_addr != fallbackAddr.sin_addr.s_addr) ||
            fromAddr.sin_port != htons(UPSTREAM_PORT)) {
            Serial.printf("[Upstream] Dropping response from untrusted IP: %s\n",
                          inet_ntoa(fromAddr.sin_addr));
            continue;
        }

        _consecutiveUdpErrors = 0;
        processReply(_replyBuf, bytesRead, serverUdpSock, false, fromAddr.sin_addr.s_addr);
    }
}

void UpstreamManager::handleUpstreamReplies(int serverUdpSock) {
    if (_upstreamSock < 0 || !_replyBuf || !_slots) return;

    struct sockaddr_in primaryAddr, fallbackAddr;
    xSemaphoreTake(_addrMutex, portMAX_DELAY);
    primaryAddr = _primaryAddr;
    fallbackAddr = _fallbackAddr;
    xSemaphoreGive(_addrMutex);

    drainUdpSocket(_upstreamSock, serverUdpSock, primaryAddr, fallbackAddr);
    if (_drainingSock >= 0) {
        drainUdpSocket(_drainingSock, serverUdpSock, primaryAddr, fallbackAddr);
    }
}

void UpstreamManager::handleTlsReplies(int serverUdpSock) {
    if (serverUdpSock >= 0) _serverUdpSock = serverUdpSock;
    if (!_replyBuf || !_slots) return;

    // Capture activeEpoch BEFORE draining _rxQueue so replies already pushed before disconnect()
    // are always delivered before any remaining in-flight slots from the old epoch fall back.
    uint32_t activeEpoch = DotClient::instance().activeEpoch();

    size_t len;
    while ((len = DotClient::instance().takeReply(_replyBuf, REPLY_BUF_SIZE)) > 0) {
        if (len < sizeof(DnsHeader)) continue;
        processReply(_replyBuf, static_cast<ssize_t>(len), serverUdpSock, true, 0);
    }

    struct sockaddr_in primaryAddr, fallbackAddr;
    xSemaphoreTake(_addrMutex, portMAX_DELAY);
    primaryAddr = _primaryAddr;
    fallbackAddr = _fallbackAddr;
    xSemaphoreGive(_addrMutex);
    uint32_t now = millis();

    uint16_t droppedTxId = 0;
    while (DotClient::instance().takeDroppedTxId(droppedTxId)) {
        for (int i = 0; i < MAX_IN_FLIGHT_QUERIES; ++i) {
            if (_slots[i].in_use && _slots[i].via_tls && _slots[i].upstream_tx_id == droppedTxId) {
                fallbackSlotFromTls(i, serverUdpSock, now, primaryAddr, fallbackAddr);
                break;
            }
        }
    }

    for (int i = 0; i < MAX_IN_FLIGHT_QUERIES; ++i) {
        if (_slots[i].in_use && _slots[i].via_tls && _slots[i].tls_epoch != activeEpoch) {
            fallbackSlotFromTls(i, serverUdpSock, now, primaryAddr, fallbackAddr);
        }
    }
}

void UpstreamManager::processReply(uint8_t* buffer, ssize_t bytesRead, int serverUdpSock,
                                   bool fromTls, uint32_t sourceIp) {
    uint16_t upstreamTxId = (static_cast<uint16_t>(buffer[0]) << 8) | buffer[1];

    int foundSlot = -1;
    for (int i = 0; i < MAX_IN_FLIGHT_QUERIES; ++i) {
        if (_slots[i].in_use && _slots[i].upstream_tx_id == upstreamTxId) {
            foundSlot = i;
            break;
        }
    }
    if (foundSlot == -1) return;

    TransactionSlot& slot = _slots[foundSlot];

    // Transport and upstream source binding:
    // Late DoT replies after plain-UDP fallback must never race or duplicate,
    // plain-UDP packets must never hijack DoT, and plain replies must match the queried resolver.
    if (fromTls) {
        if (!slot.via_tls) {
            return;
        }
    } else {
        if (slot.via_tls) {
            return;
        }
        struct sockaddr_in primaryAddr, fallbackAddr;
        xSemaphoreTake(_addrMutex, portMAX_DELAY);
        primaryAddr = _primaryAddr;
        fallbackAddr = _fallbackAddr;
        xSemaphoreGive(_addrMutex);

        uint32_t expectedIp = (slot.upstream_index == 0)
                                  ? primaryAddr.sin_addr.s_addr
                                  : fallbackAddr.sin_addr.s_addr;
        if (sourceIp != expectedIp) {
            return;
        }
    }

    // Reply must echo the question we asked (QR set, matching QNAME, QTYPE, and QCLASS).
    // Error replies (e.g. FORMERR/SERVFAIL) may omit the question; pass those through without caching.
    const DnsHeader* replyHdr = reinterpret_cast<const DnsHeader*>(buffer);
    uint16_t replyFlags = ntohs(replyHdr->flags);
    uint16_t replyQdcount = ntohs(replyHdr->qdcount);
    if (!(replyFlags & 0x8000)) {
        return;
    }
    if (replyQdcount == 0) {
        if ((replyFlags & 0x0F) == 0 || ntohs(replyHdr->ancount) != 0) {
            return;
        }
    } else if (replyQdcount == 1) {
        char replyDomain[254];
        size_t qEnd = DnsProtocol::parseQName(buffer, static_cast<size_t>(bytesRead),
                                              sizeof(DnsHeader), replyDomain, sizeof(replyDomain), false);
        if (qEnd == 0 || static_cast<size_t>(bytesRead) - qEnd < 4) {
            return;
        }
        uint16_t replyQtype = (static_cast<uint16_t>(buffer[qEnd]) << 8) | buffer[qEnd + 1];
        uint16_t replyQclass = (static_cast<uint16_t>(buffer[qEnd + 2]) << 8) | buffer[qEnd + 3];
        if (replyQtype != slot.qtype || replyQclass != slot.qclass ||
            fnv1a64(replyDomain) != slot.domain_hash || strcasecmp(replyDomain, slot.domain) != 0) {
            return;
        }
    } else {
        return;
    }

    // Plain-UDP primary succeeded -> reset primary circuit breaker
    if (!fromTls && slot.upstream_index == 0) {
        _primaryConsecutiveTimeouts = 0;
        _primaryTripped = false;
    }

    // Plain-UDP reply truncated with TC=1: upgrade to upstream TCP port 53 to fetch full answer
    bool truncated = (replyFlags & 0x0200) != 0;
    if (!fromTls && !slot.via_upstream_tcp && truncated) {
        if (startUpstreamTcp(foundSlot, sourceIp)) {
            return;
        }
    }
    slot.via_upstream_tcp = false;

    // Truncate oversized replies that exceed REPLY_BUF_SIZE
    if (static_cast<size_t>(bytesRead) > REPLY_BUF_SIZE) {
        size_t truncLen = DnsProtocol::truncateToQuestion(buffer, REPLY_BUF_SIZE);
        if (truncLen == 0) return;
        bytesRead = static_cast<ssize_t>(truncLen);
        truncated = true;
    }

    uint8_t rcode = replyFlags & 0x0F;
    uint16_t ancount = ntohs(replyHdr->ancount);

    // L11: Inspect CNAME targets in answer section against BlocklistManager
    if (slot.qclass == 1 && rcode == 0 && ancount > 0 &&
        inspectAnswerCnameBlocked(buffer, static_cast<size_t>(bytesRead))) {
        size_t qEndInSlot = 0;
        if (DnsProtocol::skipSingleQuestion(slot.query_copy, slot.query_len, qEndInSlot)) {
            size_t blockedLen = DnsProtocol::buildBlockedResponse(
                slot.query_copy, slot.query_len, qEndInSlot, slot.qtype,
                buffer, REPLY_BUF_SIZE, DNS_BLOCKED_TTL_SEC);
            if (blockedLen > 0) {
                sendToWaiters(foundSlot, buffer, blockedLen, serverUdpSock, true);
                DnsServer::instance().pulseLed();
                if (fromTls && slot.via_tls) {
                    DotClient::instance().noteReply();
                    slot.via_tls = false;
                }
                clearWaiters(foundSlot);
                slot.in_use = false;
                return;
            }
        }
    }

    // Cache positive answers as well as NXDOMAIN (RCODE=3) and NODATA (RCODE=0 && ancount==0)
    size_t replyLen = static_cast<size_t>(bytesRead);
    if (!truncated && replyLen <= DnsCache::MAX_PACKET_SIZE) {
        uint32_t ttl = 0;
        if (rcode == 0 && ancount > 0) {
            if (DnsProtocol::validateResponseRRs(buffer, replyLen)) {
                ttl = DnsProtocol::extractAnswerTTL(buffer, replyLen);
            }
        } else if (rcode == 3 || (rcode == 0 && ancount == 0)) {
            ttl = DnsProtocol::extractNegativeTTL(buffer, replyLen);
        }
        if (ttl > 0) {
            DnsCache::instance().put(slot.domain, slot.domain_hash, slot.qtype, slot.qclass,
                                     ttl, buffer, replyLen, slot.cache_flags);
        }
    }

    sendToWaiters(foundSlot, buffer, replyLen, serverUdpSock, false);

    if (fromTls && slot.via_tls) {
        DotClient::instance().noteReply();
        slot.via_tls = false;
    }

    clearWaiters(foundSlot);
    slot.in_use = false;
}

void UpstreamManager::checkTimeouts(int serverUdpSock) {
    if (serverUdpSock >= 0) _serverUdpSock = serverUdpSock;
    if (!_slots) return;
    uint32_t now = millis();
    int activePlainUdp = 0;

    struct sockaddr_in primaryAddr, fallbackAddr;
    xSemaphoreTake(_addrMutex, portMAX_DELAY);
    primaryAddr = _primaryAddr;
    fallbackAddr = _fallbackAddr;
    xSemaphoreGive(_addrMutex);

    for (int i = 0; i < MAX_IN_FLIGHT_QUERIES; ++i) {
        TransactionSlot& slot = _slots[i];
        if (!slot.in_use) continue;

        uint32_t elapsed = now - slot.sent_millis;
        if (elapsed > UPSTREAM_TIMEOUT_MS) {
            if (slot.via_tls) {
                fallbackSlotFromTls(i, serverUdpSock, now, primaryAddr, fallbackAddr);
                if (slot.in_use) activePlainUdp++;
            } else if (slot.via_upstream_tcp) {
                cleanupUpstreamTcpForSlot(i);
                if (slot.upstream_index == 0) {
                    recordPrimaryFailure(now);
                    slot.sent_millis = now;
                    if (!sendPlainUdpForSlot(slot, primaryAddr, fallbackAddr, false, now)) {
                        sendServFailToSlot(i, serverUdpSock);
                        clearWaiters(i);
                        slot.in_use = false;
                        continue;
                    }
                    activePlainUdp++;
                } else {
                    sendServFailToSlot(i, serverUdpSock);
                    clearWaiters(i);
                    slot.in_use = false;
                }
            } else if (slot.upstream_index == 0) {
                recordPrimaryFailure(now);
                slot.sent_millis = now;
                if (!sendPlainUdpForSlot(slot, primaryAddr, fallbackAddr, false, now)) {
                    sendServFailToSlot(i, serverUdpSock);
                    clearWaiters(i);
                    slot.in_use = false;
                    continue;
                }
                activePlainUdp++;
            } else {
                Serial.printf("[Upstream] No reply for %s after retries; returning SERVFAIL.\n", slot.domain);
                sendServFailToSlot(i, serverUdpSock);
                clearWaiters(i);
                slot.in_use = false;
            }
        } else if (!slot.via_tls) {
            activePlainUdp++;
        }
    }

    if (_drainingSock >= 0 && (activePlainUdp == 0 || millisReached(now, _drainingCloseAtMs))) {
        closeDrainingSocket();
    }

    // Rotate the ephemeral UDP source port on schedule even under steady plain-UDP load
    // (draining the old socket for one timeout window), or immediately on repeated UDP errors when idle.
    bool timeToRotate = (now - _lastRebindMs >= SOCKET_REBIND_INTERVAL_MS);
    bool errorRecovery = (_consecutiveUdpErrors >= 3 && activePlainUdp == 0) ||
                         (_consecutiveUdpErrors >= 10);
    if (timeToRotate || errorRecovery) {
        openUpstreamSocket(activePlainUdp > 0);
    }
}
