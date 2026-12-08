// Minimal stand-in for <Arduino.h> so header-only firmware code (dns_protocol.h, etc.)
// compiles in the host-side unit tests (pio test -e native). Not used by the firmware build.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#if defined(_WIN32)
inline uint16_t planck_bswap16(uint16_t v) { return static_cast<uint16_t>((v >> 8) | (v << 8)); }
inline uint32_t planck_bswap32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
           ((v & 0x00FF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
}
#ifndef htons
#define htons(x) planck_bswap16(static_cast<uint16_t>(x))
#endif
#ifndef ntohs
#define ntohs(x) planck_bswap16(static_cast<uint16_t>(x))
#endif
#ifndef htonl
#define htonl(x) planck_bswap32(static_cast<uint32_t>(x))
#endif
#ifndef ntohl
#define ntohl(x) planck_bswap32(static_cast<uint32_t>(x))
#endif
#else
#include <arpa/inet.h>
#endif

class IPAddress {
public:
    IPAddress() : _b{0, 0, 0, 0} {}
    IPAddress(uint8_t a, uint8_t b, uint8_t c, uint8_t d) : _b{a, b, c, d} {}
    uint8_t operator[](int i) const { return (i >= 0 && i < 4) ? _b[i] : 0; }

private:
    uint8_t _b[4];
};
