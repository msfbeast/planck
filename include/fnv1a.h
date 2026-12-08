#pragma once
#include <stdint.h>
#include <stddef.h>

// 64-bit FNV-1a parameters
static const uint64_t FNV1A_64_OFFSET = 14695981039346656037ULL;
static const uint64_t FNV1A_64_PRIME  = 1099511628211ULL;

/**
 * Calculates 64-bit FNV-1a hash of a domain name:
 * - Converts ASCII uppercase [A-Z] to lowercase [a-z]
 * - Strips trailing dot '.' if present
 */
inline uint64_t fnv1a64(const char* str, size_t len) {
    if (!str || len == 0) return 0;

    // Strip trailing dots if present (so "." and "" both return 0)
    while (len > 0 && str[len - 1] == '.') {
        len--;
    }
    if (len == 0) return 0;

    uint64_t hash = FNV1A_64_OFFSET;
    for (size_t i = 0; i < len; ++i) {
        char c = str[i];
        if (c >= 'A' && c <= 'Z') {
            c += ('a' - 'A');
        }
        hash ^= static_cast<uint8_t>(c);
        hash *= FNV1A_64_PRIME;
    }
    return hash;
}

inline uint64_t fnv1a64(const char* str) {
    if (!str) return 0;
    size_t len = 0;
    while (str[len] != '\0') len++;
    return fnv1a64(str, len);
}
