#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <algorithm>
#include "fnv1a.h"

namespace domain_match_detail {

inline bool asciiEqIgnoreCase(const char* a, size_t len, const char* b) {
    for (size_t i = 0; i < len; ++i) {
        if (b[i] == '\0') return false;
        char ca = a[i];
        if (ca >= 'A' && ca <= 'Z') ca += ('a' - 'A');
        if (ca != b[i]) return false;
    }
    return b[len] == '\0';
}

/**
 * True if `domain[0..len)` is a common 2-label ccTLD/public suffix (e.g. "co.uk", "com.au")
 * that must never wildcard-block all subdomains when appearing in a blocklist.
 */
inline bool isTwoLabelPublicSuffix(const char* domain, size_t len) {
    if (!domain || len < 4) return false;
    const char* dot = static_cast<const char*>(memchr(domain, '.', len));
    if (!dot) return false;
    size_t l1Len = static_cast<size_t>(dot - domain);
    const char* l2 = dot + 1;
    size_t l2Len = len - l1Len - 1;
    // Must be exactly 2 labels (no internal dot in l2)
    if (l1Len == 0 || l2Len == 0 || memchr(l2, '.', l2Len) != nullptr) return false;

    if (l2Len == 2) {
        static const char* const GENERIC_CC_SLDS[] = {
            "ac", "ad", "asn", "co", "com", "ed", "edu", "firm", "gen", "go", "gob",
            "gouv", "gov", "gr", "gub", "gv", "idv", "ind", "int", "lg", "ltd", "mil",
            "ne", "net", "nom", "or", "org", "per", "plc", "sch"
        };
        for (const char* sld : GENERIC_CC_SLDS) {
            if (asciiEqIgnoreCase(domain, l1Len, sld)) return true;
        }
        // Specific 2-letter SLDs under ccTLDs that are registry public suffixes
        if ((asciiEqIgnoreCase(domain, l1Len, "me") && asciiEqIgnoreCase(l2, l2Len, "uk")) ||
            (asciiEqIgnoreCase(domain, l1Len, "in") &&
             (asciiEqIgnoreCase(l2, l2Len, "th") || asciiEqIgnoreCase(l2, l2Len, "ua"))) ||
            ((asciiEqIgnoreCase(domain, l1Len, "my") || asciiEqIgnoreCase(domain, l1Len, "web") ||
              asciiEqIgnoreCase(domain, l1Len, "biz")) && asciiEqIgnoreCase(l2, l2Len, "id"))) {
            return true;
        }
        return false;
    }

    // Well-known 2-label registry suffixes under 3-letter gTLDs
    static const char* const REGISTRY_3_SUFFIXES[] = {
        "eu.org", "ae.org", "uk.com", "us.com", "de.com", "br.com", "cn.com",
        "eu.com", "za.com", "ru.com", "ar.com", "qc.com", "no.com", "sa.com",
        "se.com", "uy.com", "hk.com", "kr.com", "jp.net", "uk.net", "se.net",
        "gb.net", "hu.net", "in.net"
    };
    for (const char* suffix : REGISTRY_3_SUFFIXES) {
        if (asciiEqIgnoreCase(domain, len, suffix)) return true;
    }
    return false;
}

} // namespace domain_match_detail

/**
 * True if `domain` (lowercase, no trailing dot) is in the sorted FNV-1a hash array, or,
 * when matchParents is set, one of its parent domains is (Pi-hole style: blocking
 * example.com also blocks ads.example.com).
 * Single-label TLDs and common 2-label public suffixes (e.g. "co.uk") are never matched
 * as parents, so a list can't accidentally block an entire TLD or ccTLD zone.
 */
inline bool hashListMatches(const uint64_t* sortedHashes, size_t n,
                            const char* domain, uint64_t domainHash, bool matchParents) {
    if (!sortedHashes || n == 0 || !domain) return false;

    if (std::binary_search(sortedHashes, sortedHashes + n, domainHash)) return true;
    if (!matchParents) return false;

    // Ignore trailing dot(s) so "example.com." never produces a "com." parent that bypasses the TLD guard
    size_t domLen = strlen(domain);
    while (domLen > 0 && domain[domLen - 1] == '.') {
        domLen--;
    }
    if (domLen == 0) return false;

    size_t pos = 0;
    while (pos < domLen) {
        const char* dot = static_cast<const char*>(memchr(domain + pos, '.', domLen - pos));
        if (!dot) break;
        const char* parent = dot + 1;
        size_t parentLen = domLen - static_cast<size_t>(parent - domain);
        // Only parents with at least one internal dot, length >= 4, and not a 2-label public suffix
        if (parentLen >= 4 && memchr(parent, '.', parentLen) != nullptr &&
            !domain_match_detail::isTwoLabelPublicSuffix(parent, parentLen)) {
            if (std::binary_search(sortedHashes, sortedHashes + n, fnv1a64(parent, parentLen))) {
                return true;
            }
        }
        pos = static_cast<size_t>(parent - domain);
    }
    return false;
}
