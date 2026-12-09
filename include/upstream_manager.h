#pragma once
#include <Arduino.h>
#include <stdint.h>
#include <stddef.h>
#include <lwip/sockets.h>
#include <arpa/inet.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include "config.h"
#include "dns_client_addr.h"

struct TransactionSlot {
    bool in_use;
    uint16_t client_tx_id;
    DnsClientEndpoint client;
    uint16_t upstream_tx_id;
    uint32_t sent_millis;
    uint8_t upstream_index; // 0 = primary, 1 = fallback
    char domain[254];
    uint16_t qtype;
    uint16_t qclass;
    uint64_t domain_hash;
    uint8_t cache_flags;    // bitmask of DNS_CACHE_FLAG_{RD,CD,DO}
    uint16_t client_udp_max;
    bool has_opt;
    bool is_tcp;
    bool via_tls;           // sent over DNS-over-TLS (retried as plain DNS if it times out)
    bool via_upstream_tcp;  // upgraded to upstream TCP port 53 after TC=1 on plain UDP
    int tcp_client_fd;      // DnsServer TCP client slot index (when is_tcp == true)
    uint32_t tcp_gen;       // DnsServer TCP client generation
    uint32_t tls_epoch;     // DotClient session epoch when submitted
    uint8_t query_copy[1500];
    size_t query_len;
};

struct CoalescedWaiter {
    bool in_use;
    DnsClientEndpoint client;
    uint16_t client_tx_id;
    uint16_t client_udp_max;
    bool is_tcp;
    int tcp_index;
    uint32_t tcp_gen;
};

struct UpstreamTcpConn {
    enum State : uint8_t { IDLE = 0, CONNECTING = 1, WRITING = 2, READING = 3 };
    int fd;
    int slot_idx;
    State state;
    uint32_t server_ip;
    uint32_t started_ms;
    size_t tx_len;
    size_t tx_sent;
    size_t rx_len;
    uint16_t expected_len;
    uint8_t tx_buf[2 + 1500];
    uint8_t rx_buf[2 + 4096];
};

class UpstreamManager {
public:
    static UpstreamManager& instance();

    bool begin(const char* primaryIp = UPSTREAM_PRIMARY_IP, const char* fallbackIp = UPSTREAM_FALLBACK_IP);
    void updateResolvers(const char* primaryIp, const char* fallbackIp);

    int getSocketFd() const { return _upstreamSock; }
    void setServerUdpSockets(int udp4Sock, int udp6Sock) {
        if (udp4Sock >= 0) _serverUdpSock = udp4Sock;
        if (udp6Sock >= 0) _serverUdp6Sock = udp6Sock;
    }

    /**
     * Registers upstream UDP + draining UDP + active upstream TCP sockets in select() sets.
     */
    void prepareSelect(fd_set& readFds, fd_set& writeFds, int& maxFd, bool& hasWriteFds);

    /**
     * Handles readable/writable upstream UDP and upstream TCP fallback sockets.
     */
    void handleSelectEvents(const fd_set& readFds, const fd_set& writeFds, int serverUdpSock);

    /**
     * Forwards a DNS query asynchronously to upstream (or coalesces onto an identical in-flight query).
     * Rewrites ID, registers transaction slot, and sends via DoT or non-blocking UDP.
     */
    bool forwardQuery(const uint8_t* query, size_t queryLen,
                      const char* domain, uint16_t qtype, uint64_t domainHash,
                      const DnsClientEndpoint* clientEndpoint,
                      bool isTcp = false, int tcpFd = -1, uint16_t qclass = 1,
                      uint32_t tcpGen = 0, uint8_t cacheFlags = 0,
                      uint16_t clientUdpMax = 512, bool hasOpt = false);

    /**
     * Checks for incoming replies from upstream UDP sockets.
     * Verifies sender IP/transport, rewrites ID, routes to client, updates cache and stats.
     */
    void handleUpstreamReplies(int serverUdpSock);

    /**
     * Relays replies that arrived over DNS-over-TLS (see DotClient) and rescues dropped DoT items.
     */
    void handleTlsReplies(int serverUdpSock);

    /**
     * Checks for timeouts, handles DoT -> primary -> fallback retry, and sends SERVFAIL on final timeout.
     */
    void checkTimeouts(int serverUdpSock = -1);

    static const uint16_t EDNS_UDP_SIZE = 1232;
    static const size_t UDP_SAFE_MAX = 1472;
    static const size_t MAX_QUERY_SIZE = 1500;
    static const size_t REPLY_BUF_SIZE = 4096;

private:
    UpstreamManager();
    ~UpstreamManager();

    static const int MAX_WAITERS_PER_SLOT = 6;
    static const int MAX_PER_CLIENT_IN_FLIGHT = 32;
    static const int MAX_UPSTREAM_TCP = 2;

    bool openUpstreamSocket(bool keepOldDraining = false);
    void closeDrainingSocket();
    void drainUdpSocket(int sock, int serverUdpSock, const struct sockaddr_in& primaryAddr, const struct sockaddr_in& fallbackAddr);
    void processReply(uint8_t* buffer, ssize_t bytesRead, int serverUdpSock, bool fromTls, uint32_t sourceIp);
    void sendToWaiters(int slotIdx, uint8_t* buffer, size_t len, int serverUdpSock, bool isBlocked);
    void sendServFailToSlot(int slotIdx, int serverUdpSock);
    void clearWaiters(int slotIdx);
    void cleanupUpstreamTcpForSlot(int slotIdx);
    void closeUpstreamTcpConn(int connIdx);
    bool startUpstreamTcp(int slotIdx, uint32_t resolverIp);
    void handleUpstreamTcpConn(int connIdx, bool canRead, bool canWrite, int serverUdpSock);
    bool sendPlainUdpForSlot(TransactionSlot& slot, const struct sockaddr_in& primaryAddr,
                             const struct sockaddr_in& fallbackAddr, bool allowPrimary, uint32_t now);
    void fallbackSlotFromTls(int slotIdx, int serverUdpSock, uint32_t now,
                             const struct sockaddr_in& primaryAddr, const struct sockaddr_in& fallbackAddr);
    void recordPrimaryFailure(uint32_t now);
    bool shouldProbePrimary(uint32_t now);

    int _upstreamSock = -1;
    int _drainingSock = -1;
    int _serverUdpSock = -1;                 // DnsServer IPv4 UDP socket, captured from per-loop calls
    int _serverUdp6Sock = -1;                // DnsServer IPv6 UDP socket, set via setServerUdpSockets
    uint32_t _drainingCloseAtMs = 0;

    SemaphoreHandle_t _addrMutex = nullptr;
    struct sockaddr_in _primaryAddr;
    struct sockaddr_in _fallbackAddr;
    bool _resolversInitialized = false;

    uint32_t _lastRebindMs = 0;
    uint32_t _consecutiveUdpErrors = 0;
    uint32_t _primaryConsecutiveTimeouts = 0;
    uint32_t _primaryTrippedUntilMs = 0;
    bool _primaryTripped = false;

    TransactionSlot* _slots = nullptr;       // allocated in PSRAM in begin()
    CoalescedWaiter* _waiters = nullptr;     // MAX_IN_FLIGHT_QUERIES * MAX_WAITERS_PER_SLOT in PSRAM
    UpstreamTcpConn* _tcpConns = nullptr;    // MAX_UPSTREAM_TCP in PSRAM
    uint8_t* _replyBuf = nullptr;            // REPLY_BUF_SIZE + 1 bytes
};
