#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <sys/socket.h>
#endif

// Compact IPv4/IPv6 client identity (no port/scope; used in stats, logs, and rate limiting).
struct ClientIpKey {
    uint8_t bytes[16];
    uint8_t isIpv6;

    static ClientIpKey none() {
        ClientIpKey k;
        memset(&k, 0, sizeof(k));
        return k;
    }

    static ClientIpKey fromV4(uint32_t netIp) {
        ClientIpKey k;
        memset(&k, 0, sizeof(k));
        memcpy(k.bytes, &netIp, 4);
        return k;
    }

    static ClientIpKey fromV6(const uint8_t ip6[16]) {
        ClientIpKey k;
        memset(&k, 0, sizeof(k));
        k.isIpv6 = 1;
        if (ip6) {
            memcpy(k.bytes, ip6, 16);
        }
        return k;
    }

    uint32_t v4Net() const {
        if (isIpv6) return 0;
        uint32_t v = 0;
        memcpy(&v, bytes, 4);
        return v;
    }

    bool isZero() const {
        if (!isIpv6) return v4Net() == 0;
        for (size_t i = 0; i < 16; ++i) {
            if (bytes[i] != 0) return false;
        }
        return true;
    }

    bool operator==(const ClientIpKey& o) const {
        return isIpv6 == o.isIpv6 && memcmp(bytes, o.bytes, 16) == 0;
    }

    bool operator!=(const ClientIpKey& o) const {
        return !(*this == o);
    }

    bool operator<(const ClientIpKey& o) const {
        if (isIpv6 != o.isIpv6) return isIpv6 < o.isIpv6;
        return memcmp(bytes, o.bytes, 16) < 0;
    }

    void format(char* out, size_t cap, const char* zeroLabel = "Local") const {
        if (!out || cap == 0) return;
        if (isZero()) {
            const char* label = zeroLabel ? zeroLabel : "";
            strncpy(out, label, cap - 1);
            out[cap - 1] = '\0';
            return;
        }
#if !defined(_WIN32)
        if (inet_ntop(isIpv6 ? AF_INET6 : AF_INET, bytes, out, static_cast<socklen_t>(cap)) != nullptr) {
            out[cap - 1] = '\0';
            return;
        }
#endif
        if (!isIpv6) {
            snprintf(out, cap, "%u.%u.%u.%u", bytes[0], bytes[1], bytes[2], bytes[3]);
        } else {
            snprintf(out, cap, "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                     bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                     bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
        }
        out[cap - 1] = '\0';
    }
};

// Full UDP/TCP client address for sending replies back to the exact v4 or v6 peer (preserving IPv6 scope_id).
struct DnsClientEndpoint {
    ClientIpKey key;
    uint16_t portNet;   // network byte order
    uint32_t scopeId;   // IPv6 sin6_scope_id

    static DnsClientEndpoint none() {
        DnsClientEndpoint ep;
        ep.key = ClientIpKey::none();
        ep.portNet = 0;
        ep.scopeId = 0;
        return ep;
    }

    bool isIpv6() const { return key.isIpv6 != 0; }
};

#if !defined(_WIN32)
inline bool endpointFromSockaddr(const struct sockaddr* addr, DnsClientEndpoint& out) {
    out = DnsClientEndpoint::none();
    if (!addr) return false;
    if (addr->sa_family == AF_INET) {
        const struct sockaddr_in* in4 = reinterpret_cast<const struct sockaddr_in*>(addr);
        out.key = ClientIpKey::fromV4(in4->sin_addr.s_addr);
        out.portNet = in4->sin_port;
        return true;
    }
    if (addr->sa_family == AF_INET6) {
        const struct sockaddr_in6* in6 = reinterpret_cast<const struct sockaddr_in6*>(addr);
        out.key = ClientIpKey::fromV6(in6->sin6_addr.s6_addr);
        out.portNet = in6->sin6_port;
        out.scopeId = in6->sin6_scope_id;
        return true;
    }
    return false;
}
#endif
