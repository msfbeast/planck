// LibFuzzer target (and -DFUZZ_STANDALONE_SMOKE ASan/UBSan stress harness) for
// Planck's untrusted-input parsers: DNS wire parsing/mutation and blocklist lines.
//
// Build with libFuzzer (Linux LLVM):
//   clang++ -std=c++17 -O1 -g -fsanitize=fuzzer,address,undefined -I test/shims -I include test/fuzz/fuzz_parsers.cpp -o fuzz_parsers
//
// Build and run standalone smoke harness (macOS/Linux without libFuzzer):
//   clang++ -std=c++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -DFUZZ_STANDALONE_SMOKE -I test/shims -I include test/fuzz/fuzz_parsers.cpp -o fuzz_smoke && ./fuzz_smoke

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "blocklist_parser.h"
#include "dns_protocol.h"
#include "validation_utils.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data) return 0;

    // 1. DNS wire packet parsers (skip, parseQName, TTL extraction, RR validation, mutators)
    char domain[260];
    size_t qOff = (size >= sizeof(DnsHeader)) ? sizeof(DnsHeader) : 0;
    (void)DnsProtocol::parseQName(data, size, qOff, domain, sizeof(domain), true);
    (void)DnsProtocol::parseQName(data, size, qOff, domain, sizeof(domain), false);
    (void)DnsProtocol::skipName(data, size, qOff);
    (void)DnsProtocol::extractAnswerTTL(data, size);
    (void)DnsProtocol::extractNegativeTTL(data, size);
    (void)DnsProtocol::validateResponseRRs(data, size);

    uint16_t udpSize = 0;
    bool hasOpt = false;
    (void)DnsProtocol::extractQueryCacheFlags(data, size, udpSize, hasOpt);

    uint8_t errBuf[512];
    (void)DnsProtocol::buildErrorResponse(data, size, errBuf, sizeof(errBuf),
                                          static_cast<uint8_t>(size & 0x0F));

    size_t clampedLen = std::min<size_t>(size, 2048);
    std::vector<uint8_t> mutablePkt(data, data + clampedLen);
    if (!mutablePkt.empty()) {
        (void)DnsProtocol::clampEdnsUdpSize(mutablePkt.data(), mutablePkt.size(), 1232);
        (void)DnsProtocol::rewriteCachedTTLs(mutablePkt.data(), mutablePkt.size(), 15);
        (void)DnsProtocol::truncateToQuestion(mutablePkt.data(), mutablePkt.size());
    }

    // 2. Blocklist line extractor (strict and extended modes) & domain validators
    size_t lineLen = std::min<size_t>(size, 1024);
    std::string lineStrict(reinterpret_cast<const char*>(data), lineLen);
    lineStrict.push_back('\0');
    char* outDom = nullptr;
    (void)extractBlocklistDomain(&lineStrict[0], &outDom, false);

    std::string lineExt(reinterpret_cast<const char*>(data), lineLen);
    lineExt.push_back('\0');
    (void)extractBlocklistDomain(&lineExt[0], &outDom, true);

    std::string text(reinterpret_cast<const char*>(data), lineLen);
    (void)isValidDomainNameStr(text.c_str());
    char hostBuf[128];
    (void)extractHostFromAuthorityStr(text.c_str(), hostBuf, sizeof(hostBuf));
    (void)isJsonContentTypeStr(text.c_str());
    (void)isValidSubnetMaskStr(text.c_str());

    return 0;
}

#ifdef FUZZ_STANDALONE_SMOKE
#include <cstdio>

static uint32_t nextRand(uint32_t& state) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

int main() {
    static const std::vector<std::vector<uint8_t>> seeds = {
        {},
        {0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
         3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
         0, 1, 0, 1,
         0, 0, 41, 0x10, 0x00, 0, 0, 0x80, 0, 0, 0},
        {0x12, 0x34, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
         3, 'b', 'a', 'd', 0, 0, 1, 0, 1,
         0xC0, 0x0C, 0, 6, 0, 1, 0, 0, 0, 60, 0, 23,
         0xC0, 0x0C, 0, 0, 0, 0, 1, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0, 30},
        {0x12, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C},
    };

    for (const auto& s : seeds) {
        LLVMFuzzerTestOneInput(s.data(), s.size());
    }

    static const char* const strSeeds[] = {
        "0.0.0.0 ads.example.com",
        "||tracker.example.org^$important,all",
        "::1 ads6.example.com",
        "@@||allow.example.com^",
        "*.wild.example.net",
        "[::1]:8080",
        "Application/JSON; charset=utf-8",
    };
    for (const char* s : strSeeds) {
        LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t*>(s), std::strlen(s));
    }

    uint32_t rng = 0x504C4E4Bu;
    std::vector<uint8_t> buf(256);
    for (int iter = 0; iter < 10000; ++iter) {
        size_t len = (nextRand(rng) % 256U);
        const auto& base = seeds[static_cast<size_t>(iter) % seeds.size()];
        buf.resize(len);
        for (size_t i = 0; i < len; ++i) {
            uint8_t b = (i < base.size() && (nextRand(rng) & 3U))
                            ? base[i]
                            : static_cast<uint8_t>(nextRand(rng) & 0xFFU);
            buf[i] = b;
        }
        LLVMFuzzerTestOneInput(buf.data(), buf.size());
    }

    std::puts("[fuzz_smoke] Completed 10000+ parser fuzz iterations cleanly.");
    return 0;
}
#endif
