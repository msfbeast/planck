#pragma once
#include <stddef.h>
#include <string.h>
#include <strings.h>

namespace blocklist_parser_detail {
inline bool isSafeAdblockModifier(const char* tok, size_t len) {
    if (len == 0) return false;
    static const char* const SAFE_MODS[] = {
        "important", "all", "doc", "document", "popup", "empty", "network"
    };
    for (const char* m : SAFE_MODS) {
        if (strlen(m) == len && strncasecmp(tok, m, len) == 0) {
            return true;
        }
    }
    return false;
}

inline bool areAdblockModifiersSafe(const char* mods) {
    if (!mods || *mods == '\0') return false;
    const char* p = mods;
    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != '#' && *p != '!') {
        const char* start = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != '#' && *p != '!') {
            p++;
        }
        if (!isSafeAdblockModifier(start, static_cast<size_t>(p - start))) {
            return false;
        }
        if (*p == ',') p++;
    }
    return true;
}
} // namespace blocklist_parser_detail

/**
 * Extracts the domain from one blocklist line, in place.
 * Accepts hosts format ("0.0.0.0 ads.example.com", "127.0.0.1 ads.example.com") and
 * one-domain-per-line lists. When allowExtended is true, also accepts AdGuard/ABP
 * "||domain^" rules (with safe $important/$all modifiers), "*.wildcard" prefixes, and
 * "::" / "::1" IPv6 sinkhole prefixes while skipping "@@||..." exceptions and
 * conditional/unsupported "$..." rules. Comments (#, !, ;), blank lines, loopback
 * names and entries with invalid characters are rejected.
 *
 * Returns the domain length and points *outDomain at it (NUL-terminated inside `line`),
 * or returns 0 when the line holds no usable domain.
 */
inline size_t extractBlocklistDomain(char* line, char** outDomain, bool allowExtended = false) {
    if (!line || !outDomain) return 0;
    char* p = line;
    while (*p == ' ' || *p == '\t' || *p == '\r') p++;

    // Skip empty, comment, metadata, or Adblock exception lines
    if (*p == '\0' || *p == '#' || *p == '!' || *p == ';' || *p == '[') return 0;
    if (allowExtended && p[0] == '@' && p[1] == '@') return 0;

    // Hosts format: strip the sinkhole address
    if (strncmp(p, "0.0.0.0", 7) == 0 && (p[7] == ' ' || p[7] == '\t')) {
        p += 7;
        while (*p == ' ' || *p == '\t') p++;
    } else if (strncmp(p, "127.0.0.1", 9) == 0 && (p[9] == ' ' || p[9] == '\t')) {
        p += 9;
        while (*p == ' ' || *p == '\t') p++;
    } else if (allowExtended && strncmp(p, "::1", 3) == 0 && (p[3] == ' ' || p[3] == '\t')) {
        p += 3;
        while (*p == ' ' || *p == '\t') p++;
    } else if (allowExtended && strncmp(p, "::", 2) == 0 && (p[2] == ' ' || p[2] == '\t')) {
        p += 2;
        while (*p == ' ' || *p == '\t') p++;
    }

    if (allowExtended) {
        if (p[0] == '|' && p[1] == '|') {
            p += 2;
            if (*p == '|') return 0;
        }
        if (p[0] == '*' && p[1] == '.') {
            p += 2;
        }
    }

    // Domain token ends at whitespace or an inline comment (or ^/$ in extended mode)
    char* domainStart = p;
    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != '#' &&
           (!allowExtended || (*p != '^' && *p != '$'))) {
        p++;
    }

    if (allowExtended && (*p == '^' || *p == '$')) {
        char stop = *p;
        *p = '\0';
        const char* rest = p + 1;
        if (stop == '^') {
            if (*rest == '$') {
                if (!blocklist_parser_detail::areAdblockModifiersSafe(rest + 1)) return 0;
            } else if (*rest != '\0' && *rest != ' ' && *rest != '\t' &&
                       *rest != '\r' && *rest != '\n' && *rest != '#' && *rest != '!') {
                // Reject path/port suffixes after '^' (e.g. ||example.com^/path or ^:8080)
                return 0;
            }
        } else { // stop == '$'
            if (!blocklist_parser_detail::areAdblockModifiersSafe(rest)) return 0;
        }
    } else {
        *p = '\0';
    }

    if (strstr(domainStart, "..") != nullptr) return 0;

    size_t domainLen = strlen(domainStart);
    if (domainLen > 0 && domainStart[domainLen - 1] == '.') {
        domainStart[--domainLen] = '\0'; // strip trailing dot
    }

    // Filter out loopback/invalid names (case-insensitive)
    if (domainLen < 3 || domainLen > 253) return 0;
    if (strcasecmp(domainStart, "localhost") == 0 ||
        strcasecmp(domainStart, "localhost.localdomain") == 0 ||
        strcasecmp(domainStart, "broadcasthost") == 0 ||
        strcasecmp(domainStart, "local") == 0 ||
        strcasecmp(domainStart, "0.0.0.0") == 0) {
        return 0;
    }

    // Must contain at least one dot and no leading dot
    if (domainStart[0] == '.' || strchr(domainStart, '.') == nullptr) {
        return 0;
    }

    // Validate characters
    for (size_t k = 0; k < domainLen; ++k) {
        char ch = domainStart[k];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '-' || ch == '.' || ch == '_')) {
            return 0;
        }
    }

    *outDomain = domainStart;
    return domainLen;
}
