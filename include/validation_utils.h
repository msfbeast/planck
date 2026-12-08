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
