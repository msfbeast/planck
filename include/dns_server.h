#pragma once
#include <Arduino.h>
#include <atomic>
#include <stdint.h>
#include <lwip/sockets.h>
#include <arpa/inet.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include "dns_client_addr.h"

struct TcpClientState {
    int fd;
    DnsClientEndpoint client;
    uint32_t generation;
    uint32_t lastActivityMs;
    bool awaitingUpstream;
    uint8_t rxBuf[2 + 1500];
    size_t rxLen;
    uint16_t expectedLen;
    uint8_t txBuf[2 + 4096];
    size_t txLen;
    size_t txSent;
};

struct UdpRateEntry {
    bool active;
    ClientIpKey ip;
    uint32_t lastRefillMs;
    uint32_t lastSeenMs;
    uint32_t tokens; // milli-tokens (1000 = 1 standard UDP query)
};

class DnsServer {
public:
    static DnsServer& instance();

    bool begin();
    void setLedBlink(bool enable) { _ledBlinkEnabled.store(enable); }
    bool getLedBlink() const { return _ledBlinkEnabled.load(); }

    // Trigger blocked-query LED pulse (Core 1 DNS task)
    void pulseLed() { triggerLedPulse(); }

    // Non-blocking TCP reply handoff from UpstreamManager (Core 1 DNS task)
    bool sendTcpReply(int tcpIndex, uint32_t generation, const uint8_t* data, size_t len);
    void abortTcpClient(int tcpIndex, uint32_t generation);

    // Core 1 FreeRTOS Worker Task
    void runServerTask();

private:
    DnsServer();
    ~DnsServer();

    int _udpServerFd = -1;
    int _tcpServerFd = -1;
    int _udp6ServerFd = -1;
    int _tcp6ServerFd = -1;

    static const int MAX_TCP_CLIENTS = 4;
    static const int MAX_TCP_CLIENTS_PER_IP = 2;
    static const uint32_t TCP_CLIENT_IDLE_MS = 5000;
    static const size_t WORK_BUF_SIZE = 4096;
    static const size_t UDP_RX_BUF_SIZE = 1501;
    static const size_t UDP_RATE_TABLE_SIZE = 32;
    // Per source IP. One IP can stand for a whole household (a router or Pi-hole forwarding
    // every device's lookups), so this only stops a runaway client, not normal busy traffic.
    static const uint32_t UDP_RATE_BURST_MILLI = 400000; // 400-query burst per client IP
    static const uint32_t UDP_RATE_PER_SEC = 200;        // 200 QPS sustained refill

    TcpClientState* _tcpClients = nullptr;
    UdpRateEntry _rateTable[UDP_RATE_TABLE_SIZE] = {};

    TaskHandle_t _taskHandle = nullptr;
    std::atomic<bool> _running{false};
    std::atomic<bool> _ledBlinkEnabled{true};
    bool _ledPinAvailable = true;   // false when GPIO is in use as SD chip-select
    uint32_t _ledTurnOffMs = 0;

    uint8_t* _workBuf = nullptr;    // PSRAM buffer (4096 B)
    uint8_t* _udpRxBuf = nullptr;   // PSRAM buffer (1501 B)

    void triggerLedPulse();
    void updateLedState();

    bool isAllowedClient(const ClientIpKey& client) const;
    bool allowUdpRate(const ClientIpKey& client, uint32_t costMilli);
    void sendUdpReply(const DnsClientEndpoint& client, const uint8_t* data, size_t len) const;
    bool processClientQuery(uint8_t* queryBuf, size_t queryLen,
                            const DnsClientEndpoint* clientEndpoint,
                            bool isTcp, int tcpIndex);

    void handleUdpClientQuery(int udpFd);
    void handleTcpNewConnection(int tcpListenFd);
    void handleTcpClientData(int clientIndex);
    void processTcpRxBuffer(int clientIndex, bool peerEof);
    void flushTcpClientWrite(int clientIndex);
    void closeTcpClient(int clientIndex);
};
