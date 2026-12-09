#pragma once

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/**
 * Validates a normalized (trimmed, lowercased, trailing-dot-stripped) domain name.
 * Must be 1..253 chars, not start with '.', contain no "..", and use only [a-z0-9._-].
 */
inline bool isValidDomainNameStr(const char* domain) {
    if (!domain) return false;
    size_t len = strlen(domain);
    if (len == 0 || len > 253) return false;
    if (domain[0] == '.') return false;
    for (size_t i = 0; i < len; ++i) {
        char c = domain[i];
        if (c == '.' && i + 1 < len && domain[i + 1] == '.') {
            return false;
        }
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '-' || c == '.' || c == '_';
        if (!ok) return false;
    }
    return true;
}

/**
 * Parses a strict dotted-decimal IPv4 string ("a.b.c.d") into host-order uint32_t.
 */
inline bool parseIpv4Str(const char* s, uint32_t& outHostOrder) {
    if (!s || !*s) return false;
    uint32_t acc = 0;
    for (int part = 0; part < 4; ++part) {
        if (part > 0) {
            if (*s != '.') return false;
            ++s;
        }
        if (*s < '0' || *s > '9') return false;
        uint32_t octet = 0;
        int digits = 0;
        while (*s >= '0' && *s <= '9') {
            octet = octet * 10U + static_cast<uint32_t>(*s - '0');
            ++s;
            if (++digits > 3 || octet > 255U) return false;
        }
        acc = (acc << 8) | octet;
    }
    if (*s != '\0') return false;
    outHostOrder = acc;
    return true;
}

inline bool isValidNonZeroIpv4Str(const char* s) {
    uint32_t ip = 0;
    return parseIpv4Str(s, ip) && ip != 0U;
}

/**
 * Validates a host-order IPv4 subnet mask (first octet 255, contiguous 1s, not 255.255.255.255).
 */
inline bool isValidSubnetMaskU32(uint32_t maskHostOrder) {
    if ((maskHostOrder >> 24) != 255U || maskHostOrder == 0xFFFFFFFFU) return false;
    uint32_t inv = ~maskHostOrder;
    return (inv & (inv + 1U)) == 0U;
}

inline bool isValidSubnetMaskStr(const char* s) {
    uint32_t m = 0;
    return parseIpv4Str(s, m) && isValidSubnetMaskU32(m);
}

/**
 * Case-insensitive check that a Content-Type header is application/json (with optional parameters).
 */
inline bool isJsonContentTypeStr(const char* ct) {
    if (!ct) return false;
    while (*ct && isspace(static_cast<unsigned char>(*ct))) ++ct;
    size_t len = strlen(ct);
    while (len > 0 && isspace(static_cast<unsigned char>(ct[len - 1]))) --len;

    static const char kJsonMime[] = "application/json";
    static const size_t kMimeLen = sizeof(kJsonMime) - 1;
    if (len < kMimeLen) return false;
    for (size_t i = 0; i < kMimeLen; ++i) {
        if (static_cast<char>(tolower(static_cast<unsigned char>(ct[i]))) != kJsonMime[i]) {
            return false;
        }
    }
    if (len == kMimeLen) return true;
    return ct[kMimeLen] == ';' || ct[kMimeLen] == ' ';
}

/**
 * Returns a human-readable error if a new admin password is unacceptable, or nullptr if valid.
 */
inline const char* adminPasswordProblemStr(const char* pass,
                                           size_t minLen = 8,
                                           const char* defaultPass = "admin123") {
    if (!pass) return "Admin password must be at least 8 characters.";
    size_t len = strlen(pass);
    if (len < minLen) return "Admin password must be at least 8 characters.";
    if (len > 64) return "Admin password must be at most 64 characters.";
    if (defaultPass && strcmp(pass, defaultPass) == 0) {
        return "Pick a password other than the default.";
    }
    return nullptr;
}

/**
 * Extracts and lowercases the hostname (or bracketed IPv6 literal) from an HTTP Host/Origin authority.
 */
inline bool extractHostFromAuthorityStr(const char* authority, char* outHost, size_t outCap) {
    if (!authority || !outHost || outCap == 0) return false;

    const char* start = authority;
    while (*start && isspace(static_cast<unsigned char>(*start))) ++start;
    size_t len = strlen(start);
    while (len > 0 && isspace(static_cast<unsigned char>(start[len - 1]))) --len;
    if (len == 0) return false;

    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(start[i]);
        if (c <= 0x20 || c == '/' || c == '\\' || c == '@') return false;
    }

    size_t copyLen = len;
    bool isBracketed = (start[0] == '[');
    if (isBracketed) {
        size_t closeBracket = 0;
        bool found = false;
        for (size_t i = 1; i < len; ++i) {
            if (start[i] == ']') {
                closeBracket = i;
                found = true;
                break;
            }
        }
        if (!found || closeBracket <= 1) return false;
        size_t tailLen = len - (closeBracket + 1);
        if (tailLen > 0) {
            const char* tail = start + closeBracket + 1;
            if (tail[0] != ':' || tailLen < 2 || tailLen > 6) return false;
            for (size_t i = 1; i < tailLen; ++i) {
                if (!isdigit(static_cast<unsigned char>(tail[i]))) return false;
            }
        }
        copyLen = closeBracket + 1;
    } else {
        for (size_t i = 0; i < len; ++i) {
            if (start[i] == ':') {
                size_t portLen = len - (i + 1);
                if (portLen == 0 || portLen > 5) return false;
                for (size_t j = i + 1; j < len; ++j) {
                    if (!isdigit(static_cast<unsigned char>(start[j]))) return false;
                }
                copyLen = i;
                break;
            }
        }
        if (copyLen > 0 && start[copyLen - 1] == '.') {
            --copyLen;
        }
        if (copyLen == 0) return false;
    }

    if (copyLen >= outCap) return false;
    for (size_t i = 0; i < copyLen; ++i) {
        outHost[i] = static_cast<char>(tolower(static_cast<unsigned char>(start[i])));
    }
    outHost[copyLen] = '\0';
    return true;
}

/**
 * Returns true if normalizedDomain matches any non-comment entry in a newline-separated domain list.
 */
inline bool listContainsDomainStr(const char* list, const char* normalizedDomain) {
    if (!list || !normalizedDomain || !*normalizedDomain) return false;
    size_t targetLen = strlen(normalizedDomain);

    const char* p = list;
    while (*p != '\0') {
        const char* nl = strchr(p, '\n');
        size_t lineLen = nl ? static_cast<size_t>(nl - p) : strlen(p);

        const char* hash = static_cast<const char*>(memchr(p, '#', lineLen));
        if (hash) {
            lineLen = static_cast<size_t>(hash - p);
        }

        size_t begin = 0;
        while (begin < lineLen && isspace(static_cast<unsigned char>(p[begin]))) ++begin;
        size_t end = lineLen;
        while (end > begin && isspace(static_cast<unsigned char>(p[end - 1]))) --end;
        if (end > begin && p[end - 1] == '.') --end;

        size_t entryLen = end - begin;
        if (entryLen == targetLen) {
            bool match = true;
            for (size_t i = 0; i < entryLen; ++i) {
                char a = static_cast<char>(tolower(static_cast<unsigned char>(p[begin + i])));
                char b = static_cast<char>(tolower(static_cast<unsigned char>(normalizedDomain[i])));
                if (a != b) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }

        if (!nl) break;
        p = nl + 1;
    }
    return false;
}

/**
 * Pure IPv4 client allowlist check (host byte order) for unit-testing & DnsServer reuse.
 */
inline bool isAllowedIpv4ClientHost(uint32_t ipHost, bool isTravelMode,
                                    uint32_t apIpHost, uint32_t apMaskHost,
                                    uint32_t staIpHost, uint32_t staMaskHost) {
    // Always allow loopback (127.0.0.0/8, e.g., Serial CLI `query`)
    if ((ipHost & 0xFF000000u) == 0x7F000000u) {
        return true;
    }

    if (isTravelMode) {
        return apMaskHost != 0 && ((ipHost & apMaskHost) == (apIpHost & apMaskHost));
    }

    if (staIpHost != 0 && staMaskHost != 0 && ((ipHost & staMaskHost) == (staIpHost & staMaskHost))) {
        return true;
    }

    if ((ipHost & 0xFF000000u) == 0x0A000000u) return true; // 10.0.0.0/8
    if ((ipHost & 0xFFF00000u) == 0xAC100000u) return true; // 172.16.0.0/12
    if ((ipHost & 0xFFFF0000u) == 0xC0A80000u) return true; // 192.168.0.0/16
    if ((ipHost & 0xFFFF0000u) == 0xA9FE0000u) return true; // 169.254.0.0/16
    return false;
}

inline bool isIpv6LoopbackBytes(const uint8_t ip6[16]) {
    if (!ip6) return false;
    for (int i = 0; i < 15; ++i) {
        if (ip6[i] != 0) return false;
    }
    return ip6[15] == 1;
}

inline bool isIpv6UnspecifiedBytes(const uint8_t ip6[16]) {
    if (!ip6) return true;
    for (int i = 0; i < 16; ++i) {
        if (ip6[i] != 0) return false;
    }
    return true;
}

inline bool isIpv6MappedIpv4Bytes(const uint8_t ip6[16]) {
    if (!ip6) return false;
    for (int i = 0; i < 10; ++i) {
        if (ip6[i] != 0) return false;
    }
    return ip6[10] == 0xFF && ip6[11] == 0xFF;
}

/**
 * Pure IPv6 client allowlist check (network byte order 16-byte address).
 * Allows ::1 always; in Home mode allows link-local (fe80::/10), ULA (fc00::/7),
 * and peers matching the device's /64 global IPv6 prefix. Rejects multicast, ::, and
 * arbitrary external global addresses so Planck cannot act as an open IPv6 resolver.
 */
inline bool isAllowedIpv6ClientBytes(const uint8_t ip6[16], bool isTravelMode,
                                     const uint8_t* staGlobalPrefix64 = nullptr,
                                     bool hasStaGlobal = false) {
    if (!ip6) return false;
    if (isIpv6LoopbackBytes(ip6)) return true;
    if (isIpv6UnspecifiedBytes(ip6) || isIpv6MappedIpv4Bytes(ip6)) return false;
    if (ip6[0] == 0xFF) return false; // multicast

    // Travel mode SoftAP runs IPv4-only NAPT; do not accept upstream hotel Wi-Fi IPv6 traffic
    if (isTravelMode) return false;

    // Link-local unicast (fe80::/10)
    if (ip6[0] == 0xFE && (ip6[1] & 0xC0) == 0x80) return true;

    // Unique local addresses (fc00::/7)
    if ((ip6[0] & 0xFE) == 0xFC) return true;

    // Same /64 LAN prefix as ESP32 STA global IPv6 address
    if (hasStaGlobal && staGlobalPrefix64 && memcmp(ip6, staGlobalPrefix64, 8) == 0) {
        return true;
    }

    return false;
}
