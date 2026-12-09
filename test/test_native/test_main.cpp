// Host-side unit tests for Planck's pure logic. Run with: pio test -e native
#include <unity.h>
#include <vector>
#include <string>
#include <algorithm>

#include "fnv1a.h"
#include "time_utils.h"
#include "blocklist_parser.h"
#include "domain_match.h"
#include "dns_protocol.h"
#include "uptime.h"
#include "validation_utils.h"
#include "dns_client_addr.h"

void setUp() {}
void tearDown() {}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// Builds a standard DNS query: 12-byte header + QNAME + QTYPE + QCLASS(IN)
static std::vector<uint8_t> makeQuery(const char* name, uint16_t qtype, uint16_t id = 0x1234, uint16_t flags = 0x0100) {
    std::vector<uint8_t> p = {
        static_cast<uint8_t>(id >> 8), static_cast<uint8_t>(id & 0xFF),
        static_cast<uint8_t>(flags >> 8), static_cast<uint8_t>(flags & 0xFF),
        0, 1, 0, 0, 0, 0, 0, 0};
    std::string n(name);
    size_t start = 0;
    while (start < n.size()) {
        size_t dot = n.find('.', start);
        if (dot == std::string::npos) dot = n.size();
        p.push_back(static_cast<uint8_t>(dot - start));
        for (size_t i = start; i < dot; ++i) p.push_back(static_cast<uint8_t>(n[i]));
        start = dot + 1;
    }
    p.push_back(0);
    p.push_back(qtype >> 8);
    p.push_back(qtype & 0xFF);
    p.push_back(0);
    p.push_back(1);
    return p;
}

static uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }

// Appends an EDNS(0) OPT record advertising `udpSize` and bumps ARCOUNT
static void appendOpt(std::vector<uint8_t>& p, uint16_t udpSize) {
    const uint8_t opt[] = {0, 0, 41, static_cast<uint8_t>(udpSize >> 8), static_cast<uint8_t>(udpSize & 0xFF), 0, 0, 0, 0, 0, 0};
    p.insert(p.end(), opt, opt + sizeof(opt));
    uint16_t ar = be16(&p[10]) + 1;
    p[10] = ar >> 8;
    p[11] = ar & 0xFF;
}

// Appends a compressed-name (0xC00C) RR to `p` and bumps the 16-bit counter at `countOffset`
static void appendAnswerRR(std::vector<uint8_t>& p, uint16_t type, uint32_t ttl,
                           const std::vector<uint8_t>& rdata, size_t countOffset = 6) {
    const uint8_t hdr[] = {
        0xC0, 0x0C,
        static_cast<uint8_t>(type >> 8), static_cast<uint8_t>(type & 0xFF),
        0x00, 0x01,
        static_cast<uint8_t>((ttl >> 24) & 0xFF),
        static_cast<uint8_t>((ttl >> 16) & 0xFF),
        static_cast<uint8_t>((ttl >> 8) & 0xFF),
        static_cast<uint8_t>(ttl & 0xFF),
        static_cast<uint8_t>(rdata.size() >> 8),
        static_cast<uint8_t>(rdata.size() & 0xFF)
    };
    p.insert(p.end(), hdr, hdr + sizeof(hdr));
    p.insert(p.end(), rdata.begin(), rdata.end());
    uint16_t cnt = be16(&p[countOffset]) + 1;
    p[countOffset] = cnt >> 8;
    p[countOffset + 1] = cnt & 0xFF;
}

static std::vector<uint64_t> sortedHashes(std::initializer_list<const char*> domains) {
    std::vector<uint64_t> v;
    for (const char* d : domains) v.push_back(fnv1a64(d));
    std::sort(v.begin(), v.end());
    return v;
}

// ---------------------------------------------------------------------------
// fnv1a.h
// ---------------------------------------------------------------------------

void test_fnv1a_known_vector() {
    // Published FNV-1a 64-bit test vector for "a"
    TEST_ASSERT_TRUE(fnv1a64("a") == 0xaf63dc4c8601ec8cULL);
}

void test_fnv1a_case_and_trailing_dot_insensitive() {
    TEST_ASSERT_TRUE(fnv1a64("Ads.Example.COM") == fnv1a64("ads.example.com"));
    TEST_ASSERT_TRUE(fnv1a64("ads.example.com.") == fnv1a64("ads.example.com"));
}

void test_fnv1a_empty_is_zero() {
    TEST_ASSERT_TRUE(fnv1a64("") == 0);
    TEST_ASSERT_TRUE(fnv1a64(nullptr) == 0);
}

void test_fnv1a_bounded_len_and_dots() {
    TEST_ASSERT_TRUE(fnv1a64("ads.example.com.extra", 15) == fnv1a64("ads.example.com"));
    TEST_ASSERT_TRUE(fnv1a64("a", 0) == 0);
    TEST_ASSERT_TRUE(fnv1a64(nullptr, 5) == 0);
    TEST_ASSERT_TRUE(fnv1a64(".") == 0);
    TEST_ASSERT_TRUE(fnv1a64("...", 3) == 0);
    TEST_ASSERT_TRUE(fnv1a64("example.com..") == fnv1a64("example.com"));
}

// ---------------------------------------------------------------------------
// time_utils.h
// ---------------------------------------------------------------------------

void test_millis_reached_basic() {
    TEST_ASSERT_FALSE(millisReached(1000, 2000));
    TEST_ASSERT_TRUE(millisReached(2000, 2000));
    TEST_ASSERT_TRUE(millisReached(2500, 2000));
}

void test_millis_reached_across_wrap() {
    // Deadline set just before millis() wrapped, checked just after
    TEST_ASSERT_TRUE(millisReached(5, 0xFFFFFFF0u));
    // Deadline just after the wrap, checked just before it: not yet
    TEST_ASSERT_FALSE(millisReached(0xFFFFFFF0u, 5));
}

void test_clamp_timer_duration() {
    TEST_ASSERT_EQUAL_UINT32(300, clampTimerDurationSec(300));
    TEST_ASSERT_EQUAL_UINT32(MAX_TIMER_DURATION_SEC, clampTimerDurationSec(0xFFFFFFFFu));
    // The clamped value must not overflow when converted to milliseconds
    TEST_ASSERT_TRUE(static_cast<uint64_t>(MAX_TIMER_DURATION_SEC) * 1000ULL < 0x80000000ULL);
}

// ---------------------------------------------------------------------------
// blocklist_parser.h
// ---------------------------------------------------------------------------

static std::string extract(const char* line) {
    char buf[300];
    strncpy(buf, line, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char* out = nullptr;
    size_t len = extractBlocklistDomain(buf, &out);
    return len ? std::string(out, len) : std::string();
}

void test_parser_hosts_format() {
    TEST_ASSERT_EQUAL_STRING("ads.example.com", extract("0.0.0.0 ads.example.com").c_str());
    TEST_ASSERT_EQUAL_STRING("ads.example.com", extract("127.0.0.1\tads.example.com").c_str());
    TEST_ASSERT_EQUAL_STRING("ads.example.com", extract("  0.0.0.0   ads.example.com   # tracker").c_str());
}

void test_parser_plain_domain_and_cleanup() {
    TEST_ASSERT_EQUAL_STRING("tracker.example.net", extract("tracker.example.net").c_str());
    TEST_ASSERT_EQUAL_STRING("tracker.example.net", extract("tracker.example.net.").c_str());
    TEST_ASSERT_EQUAL_STRING("tracker.example.net", extract("tracker.example.net\r").c_str());
    TEST_ASSERT_EQUAL_STRING("_dmarc.example.org", extract("_dmarc.example.org").c_str());
}

void test_parser_rejects_comments_and_junk() {
    TEST_ASSERT_EQUAL_STRING("", extract("# comment").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("! adblock comment").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("; ini comment").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("   ").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("0.0.0.0 localhost").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("127.0.0.1 localhost.localdomain").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("0.0.0.0 0.0.0.0").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("0.0.0.0 nodots").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("bad<chars>.example.com").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("||ads.example.com^").c_str()); // adblock syntax isn't hosts
}

void test_parser_length_boundaries_and_ipv6_and_dots() {
    // 253 chars accepted, 254 chars rejected
    std::string d253 = std::string(63, 'a') + "." + std::string(63, 'b') + "." +
                       std::string(63, 'c') + "." + std::string(61, 'd');
    TEST_ASSERT_EQUAL_UINT32(253, d253.size());
    TEST_ASSERT_EQUAL_STRING(d253.c_str(), extract(d253.c_str()).c_str());

    std::string d254 = d253 + "e";
    TEST_ASSERT_EQUAL_STRING("", extract(d254.c_str()).c_str());

    // IPv6 hosts lines rejected
    TEST_ASSERT_EQUAL_STRING("", extract("::1 localhost").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("::1 ads.example.com").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("fe80::1 router.local").c_str());

    // Leading dot and empty labels ("..") rejected
    TEST_ASSERT_EQUAL_STRING("", extract(".example.com").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("0.0.0.0 .example.com").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("ads..example.com").c_str());
    TEST_ASSERT_EQUAL_STRING("", extract("example.com..").c_str());

    // Inline comment without separating space
    TEST_ASSERT_EQUAL_STRING("ads.example.com", extract("ads.example.com#comment").c_str());
}

// ---------------------------------------------------------------------------
// domain_match.h
// ---------------------------------------------------------------------------

void test_match_exact() {
    auto h = sortedHashes({"doubleclick.net", "ads.example.com"});
    TEST_ASSERT_TRUE(hashListMatches(h.data(), h.size(), "doubleclick.net", fnv1a64("doubleclick.net"), false));
    TEST_ASSERT_FALSE(hashListMatches(h.data(), h.size(), "github.com", fnv1a64("github.com"), true));
}

void test_match_subdomains_only_when_enabled() {
    auto h = sortedHashes({"doubleclick.net"});
    const char* sub = "stats.g.doubleclick.net";
    TEST_ASSERT_TRUE(hashListMatches(h.data(), h.size(), sub, fnv1a64(sub), true));
    TEST_ASSERT_FALSE(hashListMatches(h.data(), h.size(), sub, fnv1a64(sub), false));
}

void test_match_never_blocks_whole_tld() {
    auto h = sortedHashes({"com"});
    TEST_ASSERT_FALSE(hashListMatches(h.data(), h.size(), "example.com", fnv1a64("example.com"), true));
}

void test_match_parent_not_child() {
    // Listing a subdomain must not block its parent
    auto h = sortedHashes({"ads.example.com"});
    TEST_ASSERT_FALSE(hashListMatches(h.data(), h.size(), "example.com", fnv1a64("example.com"), true));
}

void test_match_empty_list() {
    TEST_ASSERT_FALSE(hashListMatches(nullptr, 0, "example.com", fnv1a64("example.com"), true));
}

void test_match_trailing_dots_and_tld_guards() {
    auto h = sortedHashes({"example.com", "com", "info"});
    TEST_ASSERT_TRUE(hashListMatches(h.data(), h.size(), "ads.example.com.", fnv1a64("ads.example.com."), true));
    TEST_ASSERT_TRUE(hashListMatches(h.data(), h.size(), "ads.example.com..", fnv1a64("ads.example.com.."), true));

    // TLD entries (including 4-char TLDs like "info") must not wildcard-block subdomains
    TEST_ASSERT_FALSE(hashListMatches(h.data(), h.size(), "clean.com.", fnv1a64("clean.com."), true));
    TEST_ASSERT_FALSE(hashListMatches(h.data(), h.size(), "sub.clean.com.", fnv1a64("sub.clean.com."), true));
    TEST_ASSERT_FALSE(hashListMatches(h.data(), h.size(), "clean.info.", fnv1a64("clean.info."), true));
    TEST_ASSERT_FALSE(hashListMatches(h.data(), h.size(), ".", fnv1a64("."), true));
    auto hDot = sortedHashes({"com."});
    TEST_ASSERT_FALSE(hashListMatches(hDot.data(), hDot.size(), "clean.com.", fnv1a64("clean.com."), true));
}

// ---------------------------------------------------------------------------
// dns_protocol.h
// ---------------------------------------------------------------------------

void test_parse_qname_simple() {
    auto q = makeQuery("Ads.Example.COM", DNS_TYPE_A);
    char out[256];
    size_t end = DnsProtocol::parseQName(q.data(), q.size(), 12, out, sizeof(out));
    TEST_ASSERT_EQUAL_STRING("ads.example.com", out); // lowercased
    TEST_ASSERT_EQUAL_UINT32(q.size() - 4, end);      // QTYPE follows
}

void test_parse_qname_compression_pointer() {
    // Question "example.com" at offset 12, then a name "www" + pointer to offset 12
    auto p = makeQuery("example.com", DNS_TYPE_A);
    size_t nameStart = p.size();
    const uint8_t tail[] = {3, 'w', 'w', 'w', 0xC0, 12};
    p.insert(p.end(), tail, tail + sizeof(tail));
    char out[256];
    size_t end = DnsProtocol::parseQName(p.data(), p.size(), nameStart, out, sizeof(out));
    TEST_ASSERT_EQUAL_STRING("www.example.com", out);
    TEST_ASSERT_EQUAL_UINT32(nameStart + sizeof(tail), end); // continues after the pointer
}

void test_parse_qname_rejects_pointer_loop() {
    std::vector<uint8_t> p(12, 0);
    p.push_back(0xC0);
    p.push_back(12); // points at itself
    char out[256];
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(p.data(), p.size(), 12, out, sizeof(out)));
}

void test_parse_qname_rejects_overrun_and_long_labels() {
    std::vector<uint8_t> p(12, 0);
    p.push_back(10); // label claims 10 bytes, only 2 follow
    p.push_back('a');
    p.push_back('b');
    char out[256];
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(p.data(), p.size(), 12, out, sizeof(out)));

    std::vector<uint8_t> q(12, 0);
    q.push_back(64); // labels are at most 63 bytes
    q.insert(q.end(), 64, 'a');
    q.push_back(0);
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(q.data(), q.size(), 12, out, sizeof(out)));
}

void test_parse_qname_rejects_small_output_buffer() {
    auto q = makeQuery("ads.example.com", DNS_TYPE_A);
    char out[8];
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(q.data(), q.size(), 12, out, sizeof(out)));
}

void test_blocked_response_a() {
    auto q = makeQuery("ads.example.com", DNS_TYPE_A, 0xBEEF);
    uint8_t r[512];
    size_t len = DnsProtocol::buildBlockedResponse(q.data(), q.size(), q.size(), DNS_TYPE_A, r, sizeof(r), 60);
    TEST_ASSERT_EQUAL_UINT32(q.size() + 16, len);
    TEST_ASSERT_EQUAL_HEX16(0xBEEF, be16(r));              // ID kept
    TEST_ASSERT_TRUE(be16(r + 2) & 0x8000);                // QR set
    TEST_ASSERT_TRUE(be16(r + 2) & 0x0100);                // RD preserved
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 2) & 0x000F);     // NOERROR
    TEST_ASSERT_EQUAL_UINT16(1, be16(r + 6));              // ANCOUNT
    const uint8_t* ans = r + q.size();
    TEST_ASSERT_EQUAL_HEX16(0xC00C, be16(ans));            // name pointer
    TEST_ASSERT_EQUAL_UINT16(DNS_TYPE_A, be16(ans + 2));
    TEST_ASSERT_EQUAL_UINT16(4, be16(ans + 10));
    const uint8_t zeros[4] = {0, 0, 0, 0};
    TEST_ASSERT_EQUAL_MEMORY(zeros, ans + 12, 4);          // 0.0.0.0
    TEST_ASSERT_EQUAL_UINT32(60, DnsProtocol::extractAnswerTTL(r, len));
}

void test_blocked_response_aaaa() {
    auto q = makeQuery("ads.example.com", DNS_TYPE_AAAA);
    uint8_t r[512];
    size_t len = DnsProtocol::buildBlockedResponse(q.data(), q.size(), q.size(), DNS_TYPE_AAAA, r, sizeof(r), 60);
    TEST_ASSERT_EQUAL_UINT32(q.size() + 28, len);
    const uint8_t* ans = r + q.size();
    TEST_ASSERT_EQUAL_UINT16(DNS_TYPE_AAAA, be16(ans + 2));
    TEST_ASSERT_EQUAL_UINT16(16, be16(ans + 10));
    const uint8_t zeros[16] = {0};
    TEST_ASSERT_EQUAL_MEMORY(zeros, ans + 12, 16);         // ::
}

void test_blocked_response_other_type_is_nodata() {
    auto q = makeQuery("ads.example.com", DNS_TYPE_MX);
    uint8_t r[512];
    size_t len = DnsProtocol::buildBlockedResponse(q.data(), q.size(), q.size(), DNS_TYPE_MX, r, sizeof(r), 60);
    TEST_ASSERT_EQUAL_UINT32(q.size(), len);
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 6));              // no answers
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 2) & 0x000F);     // NOERROR
}

void test_blocked_response_respects_buffer_size() {
    auto q = makeQuery("ads.example.com", DNS_TYPE_A);
    uint8_t r[512];
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::buildBlockedResponse(q.data(), q.size(), q.size(), DNS_TYPE_A, r, q.size() + 10, 60));
}

void test_ip_response() {
    auto q = makeQuery("nas.home", DNS_TYPE_A);
    uint8_t r[512];
    size_t len = DnsProtocol::buildIpResponse(q.data(), q.size(), q.size(), IPAddress(192, 168, 1, 100), r, sizeof(r), 60);
    TEST_ASSERT_EQUAL_UINT32(q.size() + 16, len);
    const uint8_t expected[4] = {192, 168, 1, 100};
    TEST_ASSERT_EQUAL_MEMORY(expected, r + q.size() + 12, 4);
    TEST_ASSERT_EQUAL_UINT32(60, DnsProtocol::extractAnswerTTL(r, len));
}

void test_extract_ttl_no_answers() {
    auto q = makeQuery("example.com", DNS_TYPE_A);
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::extractAnswerTTL(q.data(), q.size()));
}

void test_clamp_edns_lowers_large_size() {
    auto q = makeQuery("google.com", DNS_TYPE_TXT);
    appendOpt(q, 4096);
    TEST_ASSERT_TRUE(DnsProtocol::clampEdnsUdpSize(q.data(), q.size(), 1232));
    TEST_ASSERT_EQUAL_UINT16(1232, be16(&q[q.size() - 11 + 3])); // OPT CLASS field
}

void test_clamp_edns_keeps_small_size_and_no_opt() {
    auto q = makeQuery("google.com", DNS_TYPE_TXT);
    appendOpt(q, 512);
    TEST_ASSERT_FALSE(DnsProtocol::clampEdnsUdpSize(q.data(), q.size(), 1232));
    TEST_ASSERT_EQUAL_UINT16(512, be16(&q[q.size() - 11 + 3]));

    auto plain = makeQuery("google.com", DNS_TYPE_TXT);
    auto copy = plain;
    TEST_ASSERT_FALSE(DnsProtocol::clampEdnsUdpSize(plain.data(), plain.size(), 1232));
    TEST_ASSERT_TRUE(plain == copy);
}

void test_clamp_edns_rejects_malformed() {
    auto q = makeQuery("google.com", DNS_TYPE_TXT);
    appendOpt(q, 4096);
    q.resize(q.size() - 4); // cut into the OPT record
    TEST_ASSERT_FALSE(DnsProtocol::clampEdnsUdpSize(q.data(), q.size(), 1232));
}

void test_truncate_to_question() {
    auto q = makeQuery("google.com", DNS_TYPE_A, 0x4242);
    uint8_t r[512];
    size_t len = DnsProtocol::buildIpResponse(q.data(), q.size(), q.size(), IPAddress(1, 2, 3, 4), r, sizeof(r), 60);
    TEST_ASSERT_TRUE(len > q.size());
    size_t newLen = DnsProtocol::truncateToQuestion(r, len);
    TEST_ASSERT_EQUAL_UINT32(q.size(), newLen);       // header + question only
    TEST_ASSERT_EQUAL_HEX16(0x4242, be16(r));         // ID kept
    TEST_ASSERT_TRUE(be16(r + 2) & 0x0200);           // TC set
    TEST_ASSERT_TRUE(be16(r + 2) & 0x8000);           // still a response
    TEST_ASSERT_EQUAL_UINT16(1, be16(r + 4));         // QDCOUNT
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 6));         // ANCOUNT
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 10));        // ARCOUNT
}

void test_truncate_rejects_broken_question() {
    std::vector<uint8_t> p = {0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 30, 'a'}; // label overruns
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::truncateToQuestion(p.data(), p.size()));
}

void test_skip_name_handles_pointer() {
    const uint8_t p[] = {3, 'w', 'w', 'w', 0xC0, 12, 0xFF};
    TEST_ASSERT_EQUAL_UINT32(6, DnsProtocol::skipName(p, sizeof(p), 0));
    const uint8_t cut[] = {3, 'w', 'w'};
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::skipName(cut, sizeof(cut), 0));
}

void test_parse_qname_rejects_bad_pointers_and_chains() {
    char out[256];

    // Out-of-bounds compression target (>= packetLen)
    std::vector<uint8_t> oob(12, 0);
    oob.push_back(0xC0);
    oob.push_back(0xFF);
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(oob.data(), oob.size(), 12, out, sizeof(out)));

    // Compression target into 12-byte header (< 12)
    std::vector<uint8_t> hdrPtr(12, 0);
    hdrPtr.push_back(0xC0);
    hdrPtr.push_back(0x00);
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(hdrPtr.data(), hdrPtr.size(), 12, out, sizeof(out)));
    hdrPtr[13] = 11;
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(hdrPtr.data(), hdrPtr.size(), 12, out, sizeof(out)));

    // Truncated 1-byte pointer
    std::vector<uint8_t> halfPtr(12, 0);
    halfPtr.push_back(0xC0);
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(halfPtr.data(), halfPtr.size(), 12, out, sizeof(out)));

    // Pointer jumps to a label sequence that reaches packetLen without a 0 terminator
    std::vector<uint8_t> unterminatedTarget(12, 0);
    unterminatedTarget.push_back(0xC0);
    unterminatedTarget.push_back(14);
    unterminatedTarget.push_back(3);
    unterminatedTarget.push_back('w');
    unterminatedTarget.push_back('w');
    unterminatedTarget.push_back('w');
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(unterminatedTarget.data(), unterminatedTarget.size(), 12, out, sizeof(out)));

    // Unterminated plain labels (missing 0 root label)
    std::vector<uint8_t> unterminatedPlain(12, 0);
    unterminatedPlain.push_back(3);
    unterminatedPlain.push_back('a');
    unterminatedPlain.push_back('b');
    unterminatedPlain.push_back('c');
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(unterminatedPlain.data(), unterminatedPlain.size(), 12, out, sizeof(out)));
}

void test_parse_qname_forward_pointer_and_jump_limit() {
    char out[256];

    // Forward pointer: offset 12 has "www" + pointer to offset 20; bytes 18..19 are QTYPE placeholder;
    // offset 20 has "example.com\0".
    std::vector<uint8_t> fwd(12, 0);
    const uint8_t part1[] = {3, 'w', 'w', 'w', 0xC0, 20, 0x00, 0x01};
    const uint8_t part2[] = {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
    fwd.insert(fwd.end(), part1, part1 + sizeof(part1));
    fwd.insert(fwd.end(), part2, part2 + sizeof(part2));
    TEST_ASSERT_EQUAL_UINT32(18, DnsProtocol::parseQName(fwd.data(), fwd.size(), 12, out, sizeof(out)));
    TEST_ASSERT_EQUAL_STRING("www.example.com", out);

    // Jump limit: jumps++ > 5 allows 6 jumps and rejects 7 jumps
    auto buildChain = [](size_t numJumps) {
        std::vector<uint8_t> p(12, 0);
        for (size_t i = 0; i < numJumps; ++i) {
            uint16_t nextOff = static_cast<uint16_t>(12 + (i + 1) * 2);
            p.push_back(0xC0 | static_cast<uint8_t>(nextOff >> 8));
            p.push_back(static_cast<uint8_t>(nextOff & 0xFF));
        }
        p.push_back(1);
        p.push_back('a');
        p.push_back(0);
        return p;
    };

    auto six = buildChain(6);
    TEST_ASSERT_EQUAL_UINT32(14, DnsProtocol::parseQName(six.data(), six.size(), 12, out, sizeof(out)));
    TEST_ASSERT_EQUAL_STRING("a", out);

    auto seven = buildChain(7);
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(seven.data(), seven.size(), 12, out, sizeof(out)));
}

void test_parse_qname_rejects_embedded_nul_dot_reserved_and_long_names() {
    char out[256];

    // Embedded NUL inside label
    std::vector<uint8_t> embNul(12, 0);
    const uint8_t lNul[] = {3, 'a', '\0', 'b', 0};
    embNul.insert(embNul.end(), lNul, lNul + sizeof(lNul));
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(embNul.data(), embNul.size(), 12, out, sizeof(out)));

    // Embedded dot inside label
    std::vector<uint8_t> embDot(12, 0);
    const uint8_t lDot[] = {3, 'a', '.', 'b', 0};
    embDot.insert(embDot.end(), lDot, lDot + sizeof(lDot));
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(embDot.data(), embDot.size(), 12, out, sizeof(out)));

    // Reserved label bits (0x40 / 0x80)
    std::vector<uint8_t> res40(12, 0);
    const uint8_t l40[] = {0x41, 'a', 0};
    res40.insert(res40.end(), l40, l40 + sizeof(l40));
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(res40.data(), res40.size(), 12, out, sizeof(out)));

    std::vector<uint8_t> res80(12, 0);
    const uint8_t l80[] = {0x81, 'a', 0};
    res80.insert(res80.end(), l80, l80 + sizeof(l80));
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(res80.data(), res80.size(), 12, out, sizeof(out)));

    // Root "." (single 0 label)
    std::vector<uint8_t> root(12, 0);
    root.push_back(0);
    TEST_ASSERT_EQUAL_UINT32(13, DnsProtocol::parseQName(root.data(), root.size(), 12, out, sizeof(out)));
    TEST_ASSERT_EQUAL_STRING("", out);

    // 253-char vs 254-char domain name with DNS 254-byte buffer (253 + NUL)
    std::string d253 = std::string(63, 'a') + "." + std::string(63, 'b') + "." +
                       std::string(63, 'c') + "." + std::string(61, 'd');
    TEST_ASSERT_EQUAL_UINT32(253, d253.size());
    auto q253 = makeQuery(d253.c_str(), DNS_TYPE_A);
    char dnsBuf[254];
    TEST_ASSERT_EQUAL_UINT32(q253.size() - 4, DnsProtocol::parseQName(q253.data(), q253.size(), 12, dnsBuf, sizeof(dnsBuf)));

    std::string d254 = d253 + "e";
    auto q254 = makeQuery(d254.c_str(), DNS_TYPE_A);
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(q254.data(), q254.size(), 12, dnsBuf, sizeof(dnsBuf)));
}

void test_responses_aa_rd_and_edns_stripping() {
    // RD=0 query with EDNS OPT appended
    auto qRd0 = makeQuery("ads.example.com", DNS_TYPE_A, 0x2222, 0x0000);
    size_t qEnd = qRd0.size();
    appendOpt(qRd0, 4096);

    uint8_t r[512];
    size_t len = DnsProtocol::buildBlockedResponse(qRd0.data(), qRd0.size(), qEnd, DNS_TYPE_A, r, sizeof(r), 60);
    TEST_ASSERT_EQUAL_UINT32(qEnd + 16, len);
    TEST_ASSERT_TRUE(be16(r + 2) & 0x8000);           // QR=1
    TEST_ASSERT_TRUE(be16(r + 2) & 0x0400);           // AA=1
    TEST_ASSERT_TRUE(be16(r + 2) & 0x0080);           // RA=1
    TEST_ASSERT_FALSE(be16(r + 2) & 0x0100);          // RD=0 preserved
    TEST_ASSERT_EQUAL_UINT16(1, be16(r + 4));         // QDCOUNT
    TEST_ASSERT_EQUAL_UINT16(1, be16(r + 6));         // ANCOUNT
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 8));         // NSCOUNT
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 10));        // ARCOUNT (OPT stripped)

    // RD=1 on buildIpResponse with EDNS OPT appended
    auto qRd1 = makeQuery("nas.home", DNS_TYPE_A, 0x3333, 0x0100);
    size_t qEnd1 = qRd1.size();
    appendOpt(qRd1, 4096);
    len = DnsProtocol::buildIpResponse(qRd1.data(), qRd1.size(), qEnd1, IPAddress(192, 168, 1, 2), r, sizeof(r), 30);
    TEST_ASSERT_EQUAL_UINT32(qEnd1 + 16, len);
    TEST_ASSERT_TRUE(be16(r + 2) & 0x0400);           // AA=1
    TEST_ASSERT_TRUE(be16(r + 2) & 0x0100);           // RD=1 preserved
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 10));        // ARCOUNT stripped

    // buildNodataResponse preserves RD=0 and sets AA=1, ANCOUNT=0
    len = DnsProtocol::buildNodataResponse(qRd0.data(), qRd0.size(), qEnd, r, sizeof(r));
    TEST_ASSERT_EQUAL_UINT32(qEnd, len);
    TEST_ASSERT_TRUE(be16(r + 2) & 0x0400);           // AA=1
    TEST_ASSERT_FALSE(be16(r + 2) & 0x0100);          // RD=0 preserved
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 2) & 0x000F); // NOERROR
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 6));         // ANCOUNT=0
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 10));        // ARCOUNT=0
}

void test_servfail_response() {
    auto q = makeQuery("example.com", DNS_TYPE_A, 0xCAFE, 0x0100);
    size_t qEnd = q.size();
    appendOpt(q, 4096);

    uint8_t r[512];
    size_t len = DnsProtocol::buildServFailResponse(q.data(), q.size(), r, sizeof(r));
    TEST_ASSERT_EQUAL_UINT32(qEnd, len);
    TEST_ASSERT_EQUAL_HEX16(0xCAFE, be16(r));
    TEST_ASSERT_TRUE(be16(r + 2) & 0x8000);            // QR=1
    TEST_ASSERT_TRUE(be16(r + 2) & 0x0100);            // RD=1 preserved
    TEST_ASSERT_EQUAL_UINT16(2, be16(r + 2) & 0x000F); // SERVFAIL
    TEST_ASSERT_EQUAL_UINT16(1, be16(r + 4));          // QDCOUNT=1
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 6));          // ANCOUNT=0
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 10));         // ARCOUNT=0

    // Malformed / qdcount=0 falls back to 12-byte header with QDCOUNT=0
    std::vector<uint8_t> bad = {0x12, 0x34, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0};
    len = DnsProtocol::buildServFailResponse(bad.data(), bad.size(), r, sizeof(r));
    TEST_ASSERT_EQUAL_UINT32(12, len);
    TEST_ASSERT_FALSE(be16(r + 2) & 0x0100);           // RD=0 preserved
    TEST_ASSERT_EQUAL_UINT16(2, be16(r + 2) & 0x000F); // SERVFAIL
    TEST_ASSERT_EQUAL_UINT16(0, be16(r + 4));          // QDCOUNT=0
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::buildServFailResponse(bad.data(), bad.size(), r, 11));
}

void test_extract_ttl_multi_answer_compressed_and_malformed() {
    auto p = makeQuery("www.example.com", DNS_TYPE_A);
    // Multi-answer: CNAME (3600s) + A (45s) + A (120s) -> minimum TTL is 45
    appendAnswerRR(p, DNS_TYPE_CNAME, 3600, {3, 'c', 'd', 'n', 0xC0, 16});
    appendAnswerRR(p, DNS_TYPE_A, 45, {93, 184, 216, 34});
    appendAnswerRR(p, DNS_TYPE_A, 120, {93, 184, 216, 35});
    TEST_ASSERT_EQUAL_UINT32(45, DnsProtocol::extractAnswerTTL(p.data(), p.size()));

    // qdcount != 1 rejected
    auto badQd = p;
    badQd[5] = 2;
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::extractAnswerTTL(badQd.data(), badQd.size()));
    badQd[5] = 0;
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::extractAnswerTTL(badQd.data(), badQd.size()));

    // Truncated RR header (<10 bytes after name) rejected
    auto cutHdr = makeQuery("example.com", DNS_TYPE_A);
    appendAnswerRR(cutHdr, DNS_TYPE_A, 60, {1, 2, 3, 4});
    cutHdr.resize(cutHdr.size() - 6);
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::extractAnswerTTL(cutHdr.data(), cutHdr.size()));

    // RDLENGTH exceeding packet bounds rejected
    auto badRd = makeQuery("example.com", DNS_TYPE_A);
    appendAnswerRR(badRd, DNS_TYPE_A, 60, {1, 2, 3, 4});
    badRd.pop_back(); // missing 1 byte of rdata
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::extractAnswerTTL(badRd.data(), badRd.size()));
}

void test_clamp_edns_and_truncate_edge_cases() {
    // Preceding AN record before AR OPT record
    auto p = makeQuery("google.com", DNS_TYPE_A);
    appendAnswerRR(p, DNS_TYPE_A, 60, {8, 8, 8, 8});
    appendOpt(p, 4096);
    TEST_ASSERT_TRUE(DnsProtocol::clampEdnsUdpSize(p.data(), p.size(), 1232));
    TEST_ASSERT_EQUAL_UINT16(1232, be16(&p[p.size() - 11 + 3]));

    // qdcount != 1 rejected without mutation
    auto q2 = makeQuery("google.com", DNS_TYPE_A);
    appendOpt(q2, 4096);
    q2[5] = 2;
    auto q2Copy = q2;
    TEST_ASSERT_FALSE(DnsProtocol::clampEdnsUdpSize(q2.data(), q2.size(), 1232));
    TEST_ASSERT_TRUE(q2 == q2Copy);
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::truncateToQuestion(q2.data(), q2.size()));

    // Truncate packet with OPT record drops ARCOUNT
    auto qOpt = makeQuery("google.com", DNS_TYPE_TXT, 0x5555);
    size_t qEnd = qOpt.size();
    appendOpt(qOpt, 4096);
    size_t truncLen = DnsProtocol::truncateToQuestion(qOpt.data(), qOpt.size());
    TEST_ASSERT_EQUAL_UINT32(qEnd, truncLen);
    TEST_ASSERT_TRUE(be16(&qOpt[2]) & 0x0200);
    TEST_ASSERT_EQUAL_UINT16(0, be16(&qOpt[10]));
}

static void appendSoaNsRR(std::vector<uint8_t>& p, uint32_t rrTtl, uint32_t soaMin) {
    // MNAME = compressed pointer to QNAME (0xC00C), RNAME = root (0x00), then 5x uint32 fields
    std::vector<uint8_t> rdata = {
        0xC0, 0x0C,
        0x00,
        0x00, 0x00, 0x00, 0x01, // serial
        0x00, 0x00, 0x0E, 0x10, // refresh
        0x00, 0x00, 0x02, 0x58, // retry
        0x00, 0x09, 0x3A, 0x80, // expire
        static_cast<uint8_t>((soaMin >> 24) & 0xFF),
        static_cast<uint8_t>((soaMin >> 16) & 0xFF),
        static_cast<uint8_t>((soaMin >> 8) & 0xFF),
        static_cast<uint8_t>(soaMin & 0xFF),
    };
    appendAnswerRR(p, DNS_TYPE_SOA, rrTtl, rdata, 8);
}

void test_parser_extended_abp_and_ipv6() {
    char* dom = nullptr;

    // Extended ABP syntax accepted only when allowExtended == true
    char line1[] = "||ads.example.com^";
    TEST_ASSERT_EQUAL_UINT32(0, extractBlocklistDomain(line1, &dom, false));
    char line1b[] = "||ads.example.com^";
    TEST_ASSERT_EQUAL_UINT32(15, extractBlocklistDomain(line1b, &dom, true));
    TEST_ASSERT_EQUAL_STRING("ads.example.com", dom);

    // Safe ABP modifiers ($important, $all) accepted; $third-party / script rejected
    char lineModOk[] = "||tracker.example.org^$important,all";
    TEST_ASSERT_EQUAL_UINT32(19, extractBlocklistDomain(lineModOk, &dom, true));
    TEST_ASSERT_EQUAL_STRING("tracker.example.org", dom);

    char lineModBad[] = "||tracker.example.org^$third-party";
    TEST_ASSERT_EQUAL_UINT32(0, extractBlocklistDomain(lineModBad, &dom, true));

    // Exception rules (@@||) skipped
    char lineEx[] = "@@||good.example.com^";
    TEST_ASSERT_EQUAL_UINT32(0, extractBlocklistDomain(lineEx, &dom, true));

    // Wildcard prefix "*." stripped in extended mode, rejected in strict mode
    char lineWild1[] = "*.wild.example.net";
    TEST_ASSERT_EQUAL_UINT32(0, extractBlocklistDomain(lineWild1, &dom, false));
    char lineWild2[] = "*.wild.example.net";
    TEST_ASSERT_EQUAL_UINT32(16, extractBlocklistDomain(lineWild2, &dom, true));
    TEST_ASSERT_EQUAL_STRING("wild.example.net", dom);

    // IPv6 hosts sinkhole "::1" and "::" in extended mode only
    char lineV6a1[] = "::1 ads6.example.com";
    TEST_ASSERT_EQUAL_UINT32(0, extractBlocklistDomain(lineV6a1, &dom, false));
    char lineV6a2[] = "::1\tads6.example.com";
    TEST_ASSERT_EQUAL_UINT32(16, extractBlocklistDomain(lineV6a2, &dom, true));
    TEST_ASSERT_EQUAL_STRING("ads6.example.com", dom);

    char lineV6b[] = ":: unspec.example.org # comment";
    TEST_ASSERT_EQUAL_UINT32(18, extractBlocklistDomain(lineV6b, &dom, true));
    TEST_ASSERT_EQUAL_STRING("unspec.example.org", dom);

    // Path/port suffixes after '^' and triple bars rejected
    char linePath[] = "||example.com^/banner.js";
    TEST_ASSERT_EQUAL_UINT32(0, extractBlocklistDomain(linePath, &dom, true));
    char linePort[] = "||example.com^:8080";
    TEST_ASSERT_EQUAL_UINT32(0, extractBlocklistDomain(linePort, &dom, true));
    char lineTriple[] = "|||triple.example.com^";
    TEST_ASSERT_EQUAL_UINT32(0, extractBlocklistDomain(lineTriple, &dom, true));
}

void test_match_public_suffixes() {
    TEST_ASSERT_TRUE(domain_match_detail::isTwoLabelPublicSuffix("co.uk", 5));
    TEST_ASSERT_TRUE(domain_match_detail::isTwoLabelPublicSuffix("com.au", 6));
    TEST_ASSERT_TRUE(domain_match_detail::isTwoLabelPublicSuffix("eu.org", 6));
    TEST_ASSERT_TRUE(domain_match_detail::isTwoLabelPublicSuffix("me.uk", 5));
    TEST_ASSERT_TRUE(domain_match_detail::isTwoLabelPublicSuffix("in.th", 5));
    TEST_ASSERT_TRUE(domain_match_detail::isTwoLabelPublicSuffix("biz.id", 6));
    TEST_ASSERT_FALSE(domain_match_detail::isTwoLabelPublicSuffix("bbc.co.uk", 9));
    TEST_ASSERT_FALSE(domain_match_detail::isTwoLabelPublicSuffix("example.org", 11));
    TEST_ASSERT_FALSE(domain_match_detail::isTwoLabelPublicSuffix("doubleclick.net", 15));

    // Parent matching never treats 2-label public suffixes as blockable wildcards
    auto list = sortedHashes({"co.uk", "com.au", "eu.org", "ads.example.com"});
    TEST_ASSERT_FALSE(hashListMatches(list.data(), list.size(), "news.co.uk", fnv1a64("news.co.uk"), true));
    TEST_ASSERT_FALSE(hashListMatches(list.data(), list.size(), "shop.com.au", fnv1a64("shop.com.au"), true));
    TEST_ASSERT_FALSE(hashListMatches(list.data(), list.size(), "blog.eu.org", fnv1a64("blog.eu.org"), true));
    TEST_ASSERT_TRUE(hashListMatches(list.data(), list.size(), "sub.ads.example.com", fnv1a64("sub.ads.example.com"), true));
}

void test_dns_protocol_negative_ttl_and_flags() {
    // SOA negative TTL clamping: min(rrTtl, soaMin), clamped to [5, 300]
    auto nx = makeQuery("missing.example.com", DNS_TYPE_A, 0x1111);
    nx[3] = 0x03; // RCODE=3 (NXDOMAIN)
    appendSoaNsRR(nx, 120, 45);
    TEST_ASSERT_EQUAL_UINT32(45, DnsProtocol::extractNegativeTTL(nx.data(), nx.size(), 30, 5, 300));
    TEST_ASSERT_TRUE(DnsProtocol::validateResponseRRs(nx.data(), nx.size()));

    // Clamp below minTtl up to minTtl, above maxTtl down to maxTtl
    auto nxLow = makeQuery("low.example.com", DNS_TYPE_A);
    appendSoaNsRR(nxLow, 1, 2);
    TEST_ASSERT_EQUAL_UINT32(5, DnsProtocol::extractNegativeTTL(nxLow.data(), nxLow.size(), 30, 5, 300));

    auto nxHigh = makeQuery("high.example.com", DNS_TYPE_A);
    appendSoaNsRR(nxHigh, 900, 600);
    TEST_ASSERT_EQUAL_UINT32(300, DnsProtocol::extractNegativeTTL(nxHigh.data(), nxHigh.size(), 30, 5, 300));

    // Explicit SOA TTL=0 must not be negative-cached
    auto nxZero = makeQuery("zero.example.com", DNS_TYPE_A);
    appendSoaNsRR(nxZero, 60, 0);
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::extractNegativeTTL(nxZero.data(), nxZero.size(), 30, 5, 300));

    // Missing SOA falls back to defaultTtl
    auto nodata = makeQuery("nodata.example.com", DNS_TYPE_AAAA);
    TEST_ASSERT_EQUAL_UINT32(30, DnsProtocol::extractNegativeTTL(nodata.data(), nodata.size(), 30, 5, 300));

    // Truncated SOA rejected
    auto badSoa = nx;
    badSoa.pop_back();
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::extractNegativeTTL(badSoa.data(), badSoa.size()));
    TEST_ASSERT_FALSE(DnsProtocol::validateResponseRRs(badSoa.data(), badSoa.size()));

    // Query cache flags: RD, CD, DO, UDP size
    auto qPlain = makeQuery("a.com", DNS_TYPE_A, 0x2222, 0x0110); // RD=1, CD=1
    uint16_t udpSize = 0;
    bool hasOpt = true;
    uint8_t flags = DnsProtocol::extractQueryCacheFlags(qPlain.data(), qPlain.size(), udpSize, hasOpt);
    TEST_ASSERT_EQUAL_UINT8(DNS_CACHE_FLAG_RD | DNS_CACHE_FLAG_CD, flags);
    TEST_ASSERT_FALSE(hasOpt);
    TEST_ASSERT_EQUAL_UINT16(512, udpSize);

    auto qDo = makeQuery("dnssec.example", DNS_TYPE_A, 0x3333, 0x0100);
    const uint8_t optDo[] = {0, 0, DNS_TYPE_OPT, 0x05, 0x78, 0, 0, 0x80, 0x00, 0, 0}; // udp=1400, DO=1
    qDo.insert(qDo.end(), optDo, optDo + sizeof(optDo));
    qDo[11] = 1;
    uint8_t doFlags = DnsProtocol::extractQueryCacheFlags(qDo.data(), qDo.size(), udpSize, hasOpt);
    TEST_ASSERT_EQUAL_UINT8(DNS_CACHE_FLAG_RD | DNS_CACHE_FLAG_DO, doFlags);
    TEST_ASSERT_TRUE(hasOpt);
    TEST_ASSERT_EQUAL_UINT16(1400, udpSize);

    // rewriteCachedTTLs adjusts AN + NS, floors positive TTL at 1, preserves OPT TTL
    auto resp = makeQuery("cache.example", DNS_TYPE_A);
    appendAnswerRR(resp, DNS_TYPE_A, 120, {1, 2, 3, 4});
    appendAnswerRR(resp, DNS_TYPE_A, 10, {1, 2, 3, 5});
    appendSoaNsRR(resp, 50, 50);
    resp.insert(resp.end(), optDo, optDo + sizeof(optDo));
    resp[11] = 1;
    TEST_ASSERT_TRUE(DnsProtocol::rewriteCachedTTLs(resp.data(), resp.size(), 30));
    TEST_ASSERT_EQUAL_UINT32(1, DnsProtocol::extractAnswerTTL(resp.data(), resp.size()));
    size_t optTtlOff = resp.size() - sizeof(optDo) + 5; // root(1) + type(2) + class(2)
    TEST_ASSERT_EQUAL_UINT8(0x80, resp[optTtlOff + 2]); // DO bit untouched
}

void test_dns_protocol_error_and_strict_qname() {
    // Record type constants & SVCB truncation
    TEST_ASSERT_EQUAL_UINT16(41, DNS_TYPE_OPT);
    TEST_ASSERT_EQUAL_UINT16(64, DNS_TYPE_SVCB);
    TEST_ASSERT_EQUAL_UINT16(65, DNS_TYPE_HTTPS);

    auto svcb = makeQuery("svcb.example", DNS_TYPE_SVCB, 0x7777, 0x0100);
    size_t qEnd = svcb.size();
    appendOpt(svcb, 4096);
    TEST_ASSERT_EQUAL_UINT32(qEnd, DnsProtocol::truncateToQuestion(svcb.data(), svcb.size()));

    // buildErrorResponse with valid question keeps question & sets requested RCODE
    auto q = makeQuery("err.example", DNS_TYPE_A, 0x8888, 0x0100);
    uint8_t errBuf[64];
    size_t errLen = DnsProtocol::buildErrorResponse(q.data(), q.size(), errBuf, sizeof(errBuf), 3); // NXDOMAIN
    TEST_ASSERT_EQUAL_UINT32(q.size(), errLen);
    TEST_ASSERT_EQUAL_UINT16(0x8183, be16(&errBuf[2])); // QR=1, RD=1, RA=1, RCODE=3
    TEST_ASSERT_EQUAL_UINT16(1, be16(&errBuf[4]));      // qdcount=1

    // buildErrorResponse with invalid question sets qdcount=0
    uint8_t broken[14] = {0x99, 0x11, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 10, 'a'};
    size_t formerrLen = DnsProtocol::buildErrorResponse(broken, sizeof(broken), errBuf, sizeof(errBuf), 1);
    TEST_ASSERT_EQUAL_UINT32(12, formerrLen);
    TEST_ASSERT_EQUAL_UINT16(0x8181, be16(&errBuf[2])); // RCODE=1 (FORMERR)
    TEST_ASSERT_EQUAL_UINT16(0, be16(&errBuf[4]));      // qdcount=0

    // allowForwardPointers = false rejects forward pointer jump while true accepts it
    const uint8_t fwdPkt[] = {
        0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        0xC0, 0x0E,
        3, 'f', 'w', 'd', 0,
        0, 1, 0, 1
    };
    char domain[260];
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(fwdPkt, sizeof(fwdPkt), 12, domain, sizeof(domain), false));
    TEST_ASSERT_EQUAL_UINT32(14, DnsProtocol::parseQName(fwdPkt, sizeof(fwdPkt), 12, domain, sizeof(domain), true));
    TEST_ASSERT_EQUAL_STRING("fwd", domain);

    // Control characters (<0x20) and DEL (0x7F) rejected
    const uint8_t ctrlPkt[] = {0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'a', 0x07, 'b', 0, 0, 1, 0, 1};
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(ctrlPkt, sizeof(ctrlPkt), 12, domain, sizeof(domain)));

    // Exact 253-char domain passes; 254-char domain fails
    auto buildLongPacket = [](size_t totalChars) {
        std::vector<uint8_t> pkt(12, 0);
        pkt[5] = 1;
        size_t rem = totalChars;
        while (rem > 0) {
            if (rem < totalChars) rem--; // account for joining dot
            size_t lbl = (rem > 63) ? 63 : rem;
            pkt.push_back(static_cast<uint8_t>(lbl));
            for (size_t i = 0; i < lbl; ++i) pkt.push_back('a');
            rem -= lbl;
        }
        pkt.push_back(0);
        return pkt;
    };
    auto ok253 = buildLongPacket(253);
    size_t end253 = DnsProtocol::parseQName(ok253.data(), ok253.size(), 12, domain, sizeof(domain));
    TEST_ASSERT_NOT_EQUAL_UINT32(0, end253);
    TEST_ASSERT_EQUAL_UINT32(253, strlen(domain));

    // Build explicit 254-char name: 63 + '.' + 63 + '.' + 63 + '.' + 62 = 254
    std::vector<uint8_t> p254(12, 0);
    p254[5] = 1;
    for (int lblLen : {63, 63, 63, 62}) {
        p254.push_back(static_cast<uint8_t>(lblLen));
        for (int i = 0; i < lblLen; ++i) p254.push_back('a');
    }
    p254.push_back(0);
    TEST_ASSERT_EQUAL_UINT32(0, DnsProtocol::parseQName(p254.data(), p254.size(), 12, domain, sizeof(domain)));
}

void test_uptime_monotonic() {
    uint32_t t1 = uptimeSeconds();
    uint32_t t2 = uptimeSeconds();
    TEST_ASSERT_TRUE(t2 >= t1);
    TEST_ASSERT_TRUE(t2 - t1 <= 5U);
}

void test_validation_utils() {
    // Domain validation (normalized lowercase [a-z0-9._-], no '..', leading '.', >253)
    TEST_ASSERT_TRUE(isValidDomainNameStr("nas.home"));
    TEST_ASSERT_TRUE(isValidDomainNameStr("a_b-1.sub.example.co.uk"));
    TEST_ASSERT_FALSE(isValidDomainNameStr(nullptr));
    TEST_ASSERT_FALSE(isValidDomainNameStr(""));
    TEST_ASSERT_FALSE(isValidDomainNameStr(".leading.com"));
    TEST_ASSERT_FALSE(isValidDomainNameStr("bad..dots.com"));
    TEST_ASSERT_FALSE(isValidDomainNameStr("Mixed.Case"));
    TEST_ASSERT_FALSE(isValidDomainNameStr("bad/domain"));
    std::string max253(253, 'a');
    std::string too254(254, 'a');
    TEST_ASSERT_TRUE(isValidDomainNameStr(max253.c_str()));
    TEST_ASSERT_FALSE(isValidDomainNameStr(too254.c_str()));

    // IPv4 & subnet masks
    uint32_t ip = 0;
    TEST_ASSERT_TRUE(parseIpv4Str("192.168.1.53", ip));
    TEST_ASSERT_EQUAL_HEX32(0xC0A80135u, ip);
    TEST_ASSERT_TRUE(isValidNonZeroIpv4Str("1.1.1.1"));
    TEST_ASSERT_FALSE(isValidNonZeroIpv4Str("0.0.0.0"));
    TEST_ASSERT_FALSE(isValidNonZeroIpv4Str("256.1.1.1"));
    TEST_ASSERT_FALSE(isValidNonZeroIpv4Str("1.2.3"));
    TEST_ASSERT_FALSE(isValidNonZeroIpv4Str("1.2.3.4 "));
    TEST_ASSERT_TRUE(isValidSubnetMaskStr("255.255.255.0"));
    TEST_ASSERT_TRUE(isValidSubnetMaskStr("255.255.0.0"));
    TEST_ASSERT_TRUE(isValidSubnetMaskStr("255.255.255.252"));
    TEST_ASSERT_FALSE(isValidSubnetMaskStr("255.255.255.255"));
    TEST_ASSERT_FALSE(isValidSubnetMaskStr("0.0.0.0"));
    TEST_ASSERT_FALSE(isValidSubnetMaskStr("255.0.255.0"));

    // Content-Type JSON check
    TEST_ASSERT_TRUE(isJsonContentTypeStr("application/json"));
    TEST_ASSERT_TRUE(isJsonContentTypeStr("  Application/JSON; charset=utf-8 "));
    TEST_ASSERT_TRUE(isJsonContentTypeStr("application/json ;charset=utf-8"));
    TEST_ASSERT_FALSE(isJsonContentTypeStr("text/plain"));
    TEST_ASSERT_FALSE(isJsonContentTypeStr("application/json-patch+json"));
    TEST_ASSERT_FALSE(isJsonContentTypeStr(nullptr));

    // Admin password check
    TEST_ASSERT_NOT_NULL(adminPasswordProblemStr("1234567"));
    TEST_ASSERT_NOT_NULL(adminPasswordProblemStr("admin123"));
    std::string pw65(65, 'x');
    TEST_ASSERT_NOT_NULL(adminPasswordProblemStr(pw65.c_str()));
    TEST_ASSERT_NULL(adminPasswordProblemStr("correct-horse-battery"));

    // Host/Origin authority extraction
    char host[128];
    TEST_ASSERT_TRUE(extractHostFromAuthorityStr("Planck.Local:8080", host, sizeof(host)));
    TEST_ASSERT_EQUAL_STRING("planck.local", host);
    TEST_ASSERT_TRUE(extractHostFromAuthorityStr("planck.local.", host, sizeof(host)));
    TEST_ASSERT_EQUAL_STRING("planck.local", host);
    TEST_ASSERT_TRUE(extractHostFromAuthorityStr("[::1]:80", host, sizeof(host)));
    TEST_ASSERT_EQUAL_STRING("[::1]", host);
    TEST_ASSERT_FALSE(extractHostFromAuthorityStr("user@planck.local", host, sizeof(host)));
    TEST_ASSERT_FALSE(extractHostFromAuthorityStr("planck.local/path", host, sizeof(host)));
    TEST_ASSERT_FALSE(extractHostFromAuthorityStr("planck.local:abc", host, sizeof(host)));
    TEST_ASSERT_FALSE(extractHostFromAuthorityStr("", host, sizeof(host)));

    // List domain membership (trimmed, '#'-stripped, case-insensitive, trailing-dot-stripped)
    const char* list = "# comment\n  Ads.Example.COM. # inline\nplain.org\r\n";
    TEST_ASSERT_TRUE(listContainsDomainStr(list, "ads.example.com"));
    TEST_ASSERT_TRUE(listContainsDomainStr(list, "plain.org"));
    TEST_ASSERT_FALSE(listContainsDomainStr(list, "example.com"));
    TEST_ASSERT_FALSE(listContainsDomainStr(list, "comment"));
}

void test_client_allowlist_ipv4_and_ipv6() {
    // IPv4 allowlist: Travel AP subnet vs upstream, Home LAN vs public
    const uint32_t apIp = (192u << 24) | (168u << 16) | (4u << 8) | 1u;
    const uint32_t apMask = 0xFFFFFF00u;
    const uint32_t staIp = (192u << 24) | (168u << 16) | (1u << 8) | 53u;
    const uint32_t staMask = 0xFFFFFF00u;

    TEST_ASSERT_TRUE(isAllowedIpv4ClientHost(0x7F000001u, true, apIp, apMask, staIp, staMask));
    TEST_ASSERT_TRUE(isAllowedIpv4ClientHost((192u << 24) | (168u << 16) | (4u << 8) | 2u, true, apIp, apMask, staIp, staMask));
    TEST_ASSERT_FALSE(isAllowedIpv4ClientHost((192u << 24) | (168u << 16) | (1u << 8) | 10u, true, apIp, apMask, staIp, staMask));
    TEST_ASSERT_TRUE(isAllowedIpv4ClientHost((192u << 24) | (168u << 16) | (1u << 8) | 10u, false, apIp, apMask, staIp, staMask));
    TEST_ASSERT_TRUE(isAllowedIpv4ClientHost((10u << 24) | 2u, false, apIp, apMask, staIp, staMask));
    TEST_ASSERT_FALSE(isAllowedIpv4ClientHost((8u << 24) | (8u << 16) | (8u << 8) | 8u, false, apIp, apMask, staIp, staMask));

    // IPv6 allowlist
    const uint8_t v6Zero[16] = {};
    const uint8_t v6Loop[16] = {0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1};
    const uint8_t v6LinkLocal[16] = {0xfe,0x80, 0,0, 0,0,0,0, 0x12,0x34, 0,0, 0,0,0,5};
    const uint8_t v6Ula[16] = {0xfd,0x12, 0x34,0x56, 0,0,0,1, 0,0,0,0, 0,0,0,2};
    const uint8_t v6Mcast[16] = {0xff,0x02, 0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1};
    const uint8_t v6Mapped[16] = {0,0,0,0, 0,0,0,0, 0,0,0xff,0xff, 192,168,1,7};
    const uint8_t v6Prefix[8] = {0x24,0x01, 0x49,0x00, 0x88,0xf9, 0x0e,0x69};
    const uint8_t v6SameLan[16] = {0x24,0x01, 0x49,0x00, 0x88,0xf9, 0x0e,0x69, 0xaa,0xbb,0xcc,0xdd, 0,0,0,1};
    const uint8_t v6OtherNet[16] = {0x24,0x01, 0x49,0x00, 0x88,0xf9, 0x0e,0x70, 0,0,0,0, 0,0,0,1};

    TEST_ASSERT_TRUE(isIpv6UnspecifiedBytes(v6Zero));
    TEST_ASSERT_FALSE(isIpv6UnspecifiedBytes(v6Loop));
    TEST_ASSERT_TRUE(isIpv6LoopbackBytes(v6Loop));
    TEST_ASSERT_TRUE(isIpv6MappedIpv4Bytes(v6Mapped));

    TEST_ASSERT_FALSE(isAllowedIpv6ClientBytes(v6Zero, false, v6Prefix, true));
    TEST_ASSERT_FALSE(isAllowedIpv6ClientBytes(v6Mcast, false, v6Prefix, true));
    TEST_ASSERT_FALSE(isAllowedIpv6ClientBytes(v6Mapped, false, v6Prefix, true));
    TEST_ASSERT_TRUE(isAllowedIpv6ClientBytes(v6Loop, true, v6Prefix, true));
    TEST_ASSERT_FALSE(isAllowedIpv6ClientBytes(v6LinkLocal, true, v6Prefix, true)); // Travel rejects link-local upstream
    TEST_ASSERT_TRUE(isAllowedIpv6ClientBytes(v6LinkLocal, false, nullptr, false));
    TEST_ASSERT_TRUE(isAllowedIpv6ClientBytes(v6Ula, false, nullptr, false));
    TEST_ASSERT_FALSE(isAllowedIpv6ClientBytes(v6SameLan, false, nullptr, false));   // No global prefix -> reject GUA
    TEST_ASSERT_TRUE(isAllowedIpv6ClientBytes(v6SameLan, false, v6Prefix, true));    // Same /64 prefix -> allow
    TEST_ASSERT_FALSE(isAllowedIpv6ClientBytes(v6OtherNet, false, v6Prefix, true)); // Outside /64 -> reject
}

void test_client_ip_key_format_and_order() {
    char buf[48];
    ClientIpKey zero = ClientIpKey::none();
    TEST_ASSERT_TRUE(zero.isZero());
    zero.format(buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("Local", buf);

    uint32_t v4Net = htonl(0xC0A80107u); // 192.168.1.7
    ClientIpKey k4 = ClientIpKey::fromV4(v4Net);
    TEST_ASSERT_FALSE(k4.isZero());
    TEST_ASSERT_EQUAL_UINT32(v4Net, k4.v4Net());
    k4.format(buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("192.168.1.7", buf);

    const uint8_t v6Bytes[16] = {0x24,0x01, 0x49,0x00, 0x00,0x50, 0x00,0x09, 0,0,0,0, 0,0,0x07,0xd5};
    ClientIpKey k6 = ClientIpKey::fromV6(v6Bytes);
    TEST_ASSERT_FALSE(k6.isZero());
    k6.format(buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("2401:4900:50:9::7d5", buf);

    TEST_ASSERT_TRUE(k4 != k6);
    TEST_ASSERT_TRUE(k4 < k6);
    TEST_ASSERT_FALSE(k6 < k4);
}

int main(int, char**) {
    UNITY_BEGIN();
    RUN_TEST(test_fnv1a_known_vector);
    RUN_TEST(test_fnv1a_case_and_trailing_dot_insensitive);
    RUN_TEST(test_fnv1a_empty_is_zero);
    RUN_TEST(test_fnv1a_bounded_len_and_dots);
    RUN_TEST(test_millis_reached_basic);
    RUN_TEST(test_millis_reached_across_wrap);
    RUN_TEST(test_clamp_timer_duration);
    RUN_TEST(test_parser_hosts_format);
    RUN_TEST(test_parser_plain_domain_and_cleanup);
    RUN_TEST(test_parser_rejects_comments_and_junk);
    RUN_TEST(test_parser_length_boundaries_and_ipv6_and_dots);
    RUN_TEST(test_parser_extended_abp_and_ipv6);
    RUN_TEST(test_match_exact);
    RUN_TEST(test_match_subdomains_only_when_enabled);
    RUN_TEST(test_match_never_blocks_whole_tld);
    RUN_TEST(test_match_parent_not_child);
    RUN_TEST(test_match_empty_list);
    RUN_TEST(test_match_trailing_dots_and_tld_guards);
    RUN_TEST(test_match_public_suffixes);
    RUN_TEST(test_parse_qname_simple);
    RUN_TEST(test_parse_qname_compression_pointer);
    RUN_TEST(test_parse_qname_rejects_pointer_loop);
    RUN_TEST(test_parse_qname_rejects_overrun_and_long_labels);
    RUN_TEST(test_parse_qname_rejects_small_output_buffer);
    RUN_TEST(test_parse_qname_rejects_bad_pointers_and_chains);
    RUN_TEST(test_parse_qname_forward_pointer_and_jump_limit);
    RUN_TEST(test_parse_qname_rejects_embedded_nul_dot_reserved_and_long_names);
    RUN_TEST(test_blocked_response_a);
    RUN_TEST(test_blocked_response_aaaa);
    RUN_TEST(test_blocked_response_other_type_is_nodata);
    RUN_TEST(test_blocked_response_respects_buffer_size);
    RUN_TEST(test_ip_response);
    RUN_TEST(test_responses_aa_rd_and_edns_stripping);
    RUN_TEST(test_servfail_response);
    RUN_TEST(test_extract_ttl_no_answers);
    RUN_TEST(test_extract_ttl_multi_answer_compressed_and_malformed);
    RUN_TEST(test_dns_protocol_negative_ttl_and_flags);
    RUN_TEST(test_dns_protocol_error_and_strict_qname);
    RUN_TEST(test_clamp_edns_lowers_large_size);
    RUN_TEST(test_clamp_edns_keeps_small_size_and_no_opt);
    RUN_TEST(test_clamp_edns_rejects_malformed);
    RUN_TEST(test_truncate_to_question);
    RUN_TEST(test_truncate_rejects_broken_question);
    RUN_TEST(test_clamp_edns_and_truncate_edge_cases);
    RUN_TEST(test_skip_name_handles_pointer);
    RUN_TEST(test_uptime_monotonic);
    RUN_TEST(test_validation_utils);
    RUN_TEST(test_client_allowlist_ipv4_and_ipv6);
    RUN_TEST(test_client_ip_key_format_and_order);
    return UNITY_END();
}
