#pragma once
#include <Arduino.h>
#include <stdint.h>
#include <stddef.h>

#pragma pack(push, 1)
struct DnsHeader {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
};
#pragma pack(pop)

// DNS record types
enum DnsType : uint16_t {
    DNS_TYPE_A     = 1,
    DNS_TYPE_NS    = 2,
    DNS_TYPE_CNAME = 5,
    DNS_TYPE_SOA   = 6,
    DNS_TYPE_PTR   = 12,
    DNS_TYPE_MX    = 15,
    DNS_TYPE_TXT   = 16,
    DNS_TYPE_AAAA  = 28,
    DNS_TYPE_SRV   = 33,
    DNS_TYPE_OPT   = 41,
    DNS_TYPE_SVCB  = 64,
    DNS_TYPE_HTTPS = 65,
    DNS_TYPE_ANY   = 255
};

// Query cache key flags (bitmask stored alongside cached packets)
static const uint8_t DNS_CACHE_FLAG_RD = 0x01;
static const uint8_t DNS_CACHE_FLAG_CD = 0x02;
static const uint8_t DNS_CACHE_FLAG_DO = 0x04;

class DnsProtocol {
public:
    static const size_t MAX_DOMAIN_LEN = 253;

    /**
     * Parses QNAME from DNS packet into outDomain (dot-separated lowercase string).
     * Requires explicit termination at a 0 root label or valid terminated pointer target,
     * enforces RFC 1035 253-char limit, and rejects control/non-ASCII chars (<0x20 / >=0x7F),
     * embedded NUL/'.', and (when allowForwardPointers is false) forward compression jumps.
     * Returns the byte offset immediately following QNAME (where QTYPE starts),
     * or 0 on format error or packet overrun.
     */
    static size_t parseQName(const uint8_t* packet, size_t packetLen, size_t offset,
                             char* outDomain, size_t outMaxLen, bool allowForwardPointers = true) {
        if (!packet || offset >= packetLen || !outDomain || outMaxLen == 0) return 0;

        const size_t maxDomainLen = (outMaxLen - 1 < MAX_DOMAIN_LEN) ? (outMaxLen - 1) : MAX_DOMAIN_LEN;
        size_t currOffset = offset;
        size_t domainLen = 0;
        size_t jumps = 0;
        size_t nextOffsetAfterName = 0;
        bool terminated = false;

        while (currOffset < packetLen) {
            uint8_t len = packet[currOffset];

            // Compression pointer check (0xC0)
            if ((len & 0xC0) == 0xC0) {
                if (currOffset + 1 >= packetLen) return 0;
                if (jumps++ > 5) return 0; // Prevent infinite pointer loops

                size_t target = (static_cast<size_t>(len & 0x3F) << 8) | packet[currOffset + 1];
                if (target < sizeof(DnsHeader) || target >= packetLen || target == currOffset) {
                    return 0;
                }
                if (!allowForwardPointers && target >= currOffset) {
                    return 0;
                }

                if (nextOffsetAfterName == 0) {
                    nextOffsetAfterName = currOffset + 2;
                }
                currOffset = target;
                continue;
            }

            // End of domain name
            if (len == 0) {
                currOffset++;
                if (nextOffsetAfterName == 0) {
                    nextOffsetAfterName = currOffset;
                }
                terminated = true;
                break;
            }

            currOffset++;
            if (len > 63 || packetLen - currOffset < len) return 0;

            if (domainLen > 0) {
                if (domainLen >= maxDomainLen) return 0;
                outDomain[domainLen++] = '.';
            }

            for (size_t i = 0; i < len; ++i) {
                if (domainLen >= maxDomainLen) return 0;
                uint8_t uc = packet[currOffset + i];
                if (uc < 0x20 || uc >= 0x7F || uc == '.') return 0; // Reject control/non-ASCII/dot
                if (uc >= 'A' && uc <= 'Z') uc += ('a' - 'A');
                outDomain[domainLen++] = static_cast<char>(uc);
            }
            currOffset += len;
        }

        if (!terminated) return 0;

        outDomain[domainLen] = '\0';
        return nextOffsetAfterName;
    }

    /**
     * Builds a blocked response directly into outBuf.
     * For A: returns 0.0.0.0
     * For AAAA: returns ::
     * For others: returns NOERROR with 0 answers (NODATA)
     */
    static size_t buildBlockedResponse(const uint8_t* query, size_t queryLen,
                                       size_t questionEndOffset, uint16_t qtype,
                                       uint8_t* outBuf, size_t outBufMax,
                                       uint32_t ttl = 60) {
        if (qtype == DNS_TYPE_A) {
            if (!initResponseHeader(query, queryLen, questionEndOffset, outBuf, outBufMax, 1)) return 0;
            size_t respLen = questionEndOffset;
            if (outBufMax - respLen < 16) return 0;
            appendRrPrefix(outBuf, respLen, DNS_TYPE_A, ttl, 4);
            memset(&outBuf[respLen], 0x00, 4);
            return respLen + 4;
        }
        if (qtype == DNS_TYPE_AAAA) {
            if (!initResponseHeader(query, queryLen, questionEndOffset, outBuf, outBufMax, 1)) return 0;
            size_t respLen = questionEndOffset;
            if (outBufMax - respLen < 28) return 0;
            appendRrPrefix(outBuf, respLen, DNS_TYPE_AAAA, ttl, 16);
            memset(&outBuf[respLen], 0x00, 16);
            return respLen + 16;
        }
        return buildNodataResponse(query, queryLen, questionEndOffset, outBuf, outBufMax);
    }

    /**
     * Builds an A record response pointing to a specific IPv4 address (e.g. 192.168.4.1 for captive portal).
     */
    static size_t buildIpResponse(const uint8_t* query, size_t queryLen,
                                  size_t questionEndOffset, IPAddress ip,
                                  uint8_t* outBuf, size_t outBufMax,
                                  uint32_t ttl = 10) {
        if (!initResponseHeader(query, queryLen, questionEndOffset, outBuf, outBufMax, 1)) return 0;
        size_t respLen = questionEndOffset;
        if (outBufMax - respLen < 16) return 0;
        appendRrPrefix(outBuf, respLen, DNS_TYPE_A, ttl, 4);
        outBuf[respLen++] = ip[0];
        outBuf[respLen++] = ip[1];
        outBuf[respLen++] = ip[2];
        outBuf[respLen++] = ip[3];
        return respLen;
    }

    /**
     * Builds a NOERROR response with 0 answers (NODATA).
     */
    static size_t buildNodataResponse(const uint8_t* query, size_t queryLen,
                                      size_t questionEndOffset,
                                      uint8_t* outBuf, size_t outBufMax) {
        if (!initResponseHeader(query, queryLen, questionEndOffset, outBuf, outBufMax, 0)) return 0;
        return questionEndOffset;
    }

    /**
     * Builds an error response (FORMERR=1, SERVFAIL=2, NOTIMP=4, etc.), preserving the first
     * question when valid (unless rcode == 1 / FORMERR where the question itself may be malformed).
     */
    static size_t buildErrorResponse(const uint8_t* query, size_t queryLen,
                                     uint8_t* outBuf, size_t outBufMax, uint8_t rcode) {
        if (!query || queryLen < sizeof(DnsHeader) || !outBuf || outBufMax < sizeof(DnsHeader)) return 0;

        const DnsHeader* qHdr = reinterpret_cast<const DnsHeader*>(query);
        size_t copyLen = sizeof(DnsHeader);
        uint16_t outQd = 0;
        if (rcode != 1 && ntohs(qHdr->qdcount) == 1) {
            size_t end = skipName(query, queryLen, sizeof(DnsHeader));
            if (end != 0 && queryLen - end >= 4 && end + 4 <= outBufMax) {
                copyLen = end + 4;
                outQd = 1;
            }
        }

        memcpy(outBuf, query, copyLen);
        DnsHeader* hdr = reinterpret_cast<DnsHeader*>(outBuf);
        uint16_t queryFlags = ntohs(hdr->flags);
        // QR=1, RA=1, preserve Opcode + RD, set RCODE
        hdr->flags = htons(static_cast<uint16_t>(0x8080 | (queryFlags & 0x7900) | (rcode & 0x0F)));
        hdr->qdcount = htons(outQd);
        hdr->ancount = 0;
        hdr->nscount = 0;
        hdr->arcount = 0;
        return copyLen;
    }

    /**
     * Builds a SERVFAIL (RCODE=2) response preserving the first question when valid.
     */
    static size_t buildServFailResponse(const uint8_t* query, size_t queryLen,
                                        uint8_t* outBuf, size_t outBufMax) {
        return buildErrorResponse(query, queryLen, outBuf, outBufMax, 2);
    }

    /**
     * Returns the offset just past the (possibly compressed) name at `offset`, or 0 if it
     * runs past the packet. Does not follow pointers: a pointer ends the name in place.
     */
    static size_t skipName(const uint8_t* packet, size_t len, size_t offset) {
        if (!packet || offset >= len) return 0;
        while (offset < len) {
            uint8_t l = packet[offset];
            if ((l & 0xC0) == 0xC0) return (len - offset >= 2) ? offset + 2 : 0;
            if (l > 63) return 0;
            if (l == 0) return offset + 1;
            offset++;
            if (len - offset < l) return 0;
            offset += l;
        }
        return 0;
    }

    /**
     * Skips a single-question header+question section and sets `offset` right after QCLASS.
     */
    static bool skipSingleQuestion(const uint8_t* packet, size_t len, size_t& offset) {
        if (!packet || len < sizeof(DnsHeader)) return false;
        const DnsHeader* hdr = reinterpret_cast<const DnsHeader*>(packet);
        if (ntohs(hdr->qdcount) != 1) return false;
        size_t end = skipName(packet, len, sizeof(DnsHeader));
        if (end == 0 || len - end < 4) return false;
        offset = end + 4;
        return true;
    }

    /**
     * Parses one RR starting at `offset` (advancing `offset` to the next RR on success).
     * `hdrOffset` receives the byte offset of the 10-byte RR fixed header (TYPE..RDLENGTH).
     */
    static bool parseNextRr(const uint8_t* packet, size_t len, size_t& offset,
                            size_t& hdrOffset, uint16_t& type, uint16_t& rrClass,
                            uint32_t& ttl, uint16_t& rdlen) {
        size_t nameEnd = skipName(packet, len, offset);
        if (nameEnd == 0 || len - nameEnd < 10) return false;
        hdrOffset = nameEnd;
        type = readU16(packet + nameEnd);
        rrClass = readU16(packet + nameEnd + 2);
        ttl = readU32(packet + nameEnd + 4);
        rdlen = readU16(packet + nameEnd + 8);
        size_t rdataStart = nameEnd + 10;
        if (len - rdataStart < rdlen) return false;
        offset = rdataStart + rdlen;
        return true;
    }

    /**
     * Extracts cache key flags (RD, CD, EDNS DO) and client EDNS UDP payload limit from a query.
     */
    static uint8_t extractQueryCacheFlags(const uint8_t* packet, size_t len,
                                          uint16_t& outUdpSize, bool& outHasOpt) {
        outUdpSize = 512;
        outHasOpt = false;
        if (!packet || len < sizeof(DnsHeader)) return 0;

        const DnsHeader* hdr = reinterpret_cast<const DnsHeader*>(packet);
        uint16_t flags = ntohs(hdr->flags);
        uint8_t cacheFlags = 0;
        if (flags & 0x0100) cacheFlags |= DNS_CACHE_FLAG_RD;
        if (flags & 0x0010) cacheFlags |= DNS_CACHE_FLAG_CD;

        size_t offset = 0;
        if (!skipSingleQuestion(packet, len, offset)) return cacheFlags;

        uint32_t records = static_cast<uint32_t>(ntohs(hdr->ancount)) +
                           static_cast<uint32_t>(ntohs(hdr->nscount)) +
                           static_cast<uint32_t>(ntohs(hdr->arcount));
        for (uint32_t i = 0; i < records; ++i) {
            size_t hdrOff = 0;
            uint16_t type = 0, rrClass = 0, rdlen = 0;
            uint32_t ttl = 0;
            if (!parseNextRr(packet, len, offset, hdrOff, type, rrClass, ttl, rdlen)) break;
            if (type == DNS_TYPE_OPT) {
                outHasOpt = true;
                outUdpSize = rrClass;
                if (packet[hdrOff + 6] & 0x80) {
                    cacheFlags |= DNS_CACHE_FLAG_DO;
                }
                break;
            }
        }
        return cacheFlags;
    }

    /**
     * Lowers the EDNS(0) UDP payload size advertised by a query's OPT record to `maxSize`.
     * Keeps upstream replies small enough to arrive unfragmented (this lwIP build doesn't
     * reassemble IP fragments); larger answers come back with TC set instead.
     * Returns true if the packet was changed.
     */
    static bool clampEdnsUdpSize(uint8_t* packet, size_t len, uint16_t maxSize) {
        size_t offset = 0;
        if (!skipSingleQuestion(packet, len, offset)) return false;

        const DnsHeader* hdr = reinterpret_cast<const DnsHeader*>(packet);
        uint32_t records = static_cast<uint32_t>(ntohs(hdr->ancount)) +
                           static_cast<uint32_t>(ntohs(hdr->nscount)) +
                           static_cast<uint32_t>(ntohs(hdr->arcount));
        for (uint32_t i = 0; i < records; ++i) {
            size_t hdrOff = 0;
            uint16_t type = 0, udpSize = 0, rdlen = 0;
            uint32_t ttl = 0;
            if (!parseNextRr(packet, len, offset, hdrOff, type, udpSize, ttl, rdlen)) return false;
            if (type == DNS_TYPE_OPT) { // OPT: CLASS holds the requester's UDP payload size
                if (udpSize <= maxSize) return false;
                packet[hdrOff + 2] = maxSize >> 8;
                packet[hdrOff + 3] = maxSize & 0xFF;
                return true;
            }
        }
        return false;
    }

    /**
     * Turns a reply that is too large to relay into a valid "truncated" reply: keeps the
     * header and single question, sets TC (client should retry over TCP) and drops all records.
     * Returns the new length, or 0 if the question is missing or malformed.
     */
    static size_t truncateToQuestion(uint8_t* packet, size_t len) {
        size_t end = 0;
        if (!skipSingleQuestion(packet, len, end)) return 0;

        DnsHeader* hdr = reinterpret_cast<DnsHeader*>(packet);
        hdr->flags = htons(ntohs(hdr->flags) | 0x0200); // TC
        hdr->qdcount = htons(1);
        hdr->ancount = 0;
        hdr->nscount = 0;
        hdr->arcount = 0;
        return end;
    }

    /**
     * Extracts the minimum TTL across all answer RRs in a single-question DNS response packet.
     * Returns 0 if no answers exist or if parsing/bounds validation fails.
     */
    static uint32_t extractAnswerTTL(const uint8_t* packet, size_t len) {
        size_t offset = 0;
        if (!skipSingleQuestion(packet, len, offset)) return 0;

        const DnsHeader* hdr = reinterpret_cast<const DnsHeader*>(packet);
        uint16_t ancount = ntohs(hdr->ancount);
        if (ancount == 0) return 0;

        uint32_t minTtl = 0xFFFFFFFFu;
        for (uint16_t i = 0; i < ancount; ++i) {
            size_t hdrOff = 0;
            uint16_t type = 0, rrClass = 0, rdlen = 0;
            uint32_t ttl = 0;
            if (!parseNextRr(packet, len, offset, hdrOff, type, rrClass, ttl, rdlen)) return 0;
            if (ttl < minTtl) minTtl = ttl;
        }
        return minTtl;
    }

    /**
     * Extracts RFC 2308 negative caching TTL from SOA (min(RR TTL, SOA MINIMUM)) in nscount
     * for NXDOMAIN (RCODE=3) or NODATA (RCODE=0, ancount=0) replies, clamped to [minTtl, maxTtl].
     * Returns 0 on malformed packets or when an SOA explicitly specifies 0 TTL.
     */
    static uint32_t extractNegativeTTL(const uint8_t* packet, size_t len,
                                       uint32_t defaultTtl = 30,
                                       uint32_t minTtl = 5,
                                       uint32_t maxTtl = 300) {
        size_t offset = 0;
        if (!skipSingleQuestion(packet, len, offset)) return 0;

        const DnsHeader* hdr = reinterpret_cast<const DnsHeader*>(packet);
        uint16_t ancount = ntohs(hdr->ancount);
        uint16_t nscount = ntohs(hdr->nscount);
        uint16_t arcount = ntohs(hdr->arcount);

        uint32_t minAnsTtl = 0xFFFFFFFFu;
        for (uint16_t i = 0; i < ancount; ++i) {
            size_t hdrOff = 0;
            uint16_t type = 0, rrClass = 0, rdlen = 0;
            uint32_t ttl = 0;
            if (!parseNextRr(packet, len, offset, hdrOff, type, rrClass, ttl, rdlen)) return 0;
            if (ttl < minAnsTtl) minAnsTtl = ttl;
        }

        bool foundSoa = false;
        uint32_t soaTtl = 0xFFFFFFFFu;
        for (uint16_t i = 0; i < nscount; ++i) {
            size_t hdrOff = 0;
            uint16_t type = 0, rrClass = 0, rdlen = 0;
            uint32_t rrTtl = 0;
            if (!parseNextRr(packet, len, offset, hdrOff, type, rrClass, rrTtl, rdlen)) return 0;
            if (type == DNS_TYPE_SOA) {
                size_t rdataStart = hdrOff + 10;
                size_t rdataEnd = rdataStart + rdlen;
                size_t p = skipName(packet, rdataEnd, rdataStart);
                if (p == 0) return 0;
                p = skipName(packet, rdataEnd, p);
                if (p == 0 || (rdataEnd - p) != 20) return 0;
                uint32_t soaMin = readU32(packet + p + 16);
                uint32_t cand = (rrTtl < soaMin) ? rrTtl : soaMin;
                if (!foundSoa || cand < soaTtl) {
                    soaTtl = cand;
                    foundSoa = true;
                }
            }
        }

        for (uint16_t i = 0; i < arcount; ++i) {
            size_t hdrOff = 0;
            uint16_t type = 0, rrClass = 0, rdlen = 0;
            uint32_t ttl = 0;
            if (!parseNextRr(packet, len, offset, hdrOff, type, rrClass, ttl, rdlen)) return 0;
        }

        uint32_t chosen = foundSoa ? soaTtl : defaultTtl;
        if (ancount > 0 && minAnsTtl < chosen) {
            chosen = minAnsTtl;
        }
        if (chosen == 0) return 0;
        if (chosen < minTtl) chosen = minTtl;
        if (chosen > maxTtl) chosen = maxTtl;
        return chosen;
    }

    /**
     * Validates that all RRs in a single-question response fall cleanly inside `len`.
     */
    static bool validateResponseRRs(const uint8_t* packet, size_t len) {
        size_t offset = 0;
        if (!skipSingleQuestion(packet, len, offset)) return false;
        const DnsHeader* hdr = reinterpret_cast<const DnsHeader*>(packet);
        uint32_t records = static_cast<uint32_t>(ntohs(hdr->ancount)) +
                           static_cast<uint32_t>(ntohs(hdr->nscount)) +
                           static_cast<uint32_t>(ntohs(hdr->arcount));
        for (uint32_t i = 0; i < records; ++i) {
            size_t hdrOff = 0;
            uint16_t type = 0, rrClass = 0, rdlen = 0;
            uint32_t ttl = 0;
            if (!parseNextRr(packet, len, offset, hdrOff, type, rrClass, ttl, rdlen)) return false;
        }
        return true;
    }

    /**
     * Adjusts TTLs across answer, authority, and non-OPT additional RRs by subtracting `elapsedSec`.
     */
    static bool rewriteCachedTTLs(uint8_t* packet, size_t len, uint32_t elapsedSec) {
        size_t offset = 0;
        if (!skipSingleQuestion(packet, len, offset)) return false;

        const DnsHeader* hdr = reinterpret_cast<const DnsHeader*>(packet);
        uint32_t records = static_cast<uint32_t>(ntohs(hdr->ancount)) +
                           static_cast<uint32_t>(ntohs(hdr->nscount)) +
                           static_cast<uint32_t>(ntohs(hdr->arcount));
        for (uint32_t i = 0; i < records; ++i) {
            size_t hdrOff = 0;
            uint16_t type = 0, rrClass = 0, rdlen = 0;
            uint32_t origTtl = 0;
            if (!parseNextRr(packet, len, offset, hdrOff, type, rrClass, origTtl, rdlen)) return false;
            if (type != DNS_TYPE_OPT) {
                uint32_t newTtl = (origTtl > elapsedSec) ? (origTtl - elapsedSec) : (origTtl > 0 ? 1u : 0u);
                packet[hdrOff + 4] = static_cast<uint8_t>((newTtl >> 24) & 0xFF);
                packet[hdrOff + 5] = static_cast<uint8_t>((newTtl >> 16) & 0xFF);
                packet[hdrOff + 6] = static_cast<uint8_t>((newTtl >> 8) & 0xFF);
                packet[hdrOff + 7] = static_cast<uint8_t>(newTtl & 0xFF);
            }
        }
        return true;
    }

private:
    static uint16_t readU16(const uint8_t* p) {
        return (static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]);
    }

    static uint32_t readU32(const uint8_t* p) {
        return (static_cast<uint32_t>(p[0]) << 24) |
               (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) |
               static_cast<uint32_t>(p[3]);
    }
    static bool initResponseHeader(const uint8_t* query, size_t queryLen,
                                   size_t questionEndOffset,
                                   uint8_t* outBuf, size_t outBufMax,
                                   uint16_t ancount) {
        if (!query || queryLen < sizeof(DnsHeader) ||
            questionEndOffset < sizeof(DnsHeader) || questionEndOffset > queryLen ||
            !outBuf || questionEndOffset > outBufMax) {
            return false;
        }

        memcpy(outBuf, query, questionEndOffset);
        DnsHeader* hdr = reinterpret_cast<DnsHeader*>(outBuf);
        // Flags: QR=1 (response), AA=1, RA=1, RD copied from query, RCODE=0 (NOERROR)
        uint16_t queryFlags = ntohs(hdr->flags);
        uint16_t respFlags = 0x8480 | (queryFlags & 0x0100);
        hdr->flags = htons(respFlags);
        hdr->qdcount = htons(1);
        hdr->ancount = htons(ancount);
        hdr->nscount = 0;
        hdr->arcount = 0;
        return true;
    }

    static void appendRrPrefix(uint8_t* outBuf, size_t& respLen,
                               uint16_t type, uint32_t ttl, uint16_t rdlen) {
        outBuf[respLen++] = 0xC0;
        outBuf[respLen++] = 0x0C; // Pointer to QNAME at byte 12
        outBuf[respLen++] = (type >> 8) & 0xFF;
        outBuf[respLen++] = type & 0xFF;
        outBuf[respLen++] = 0x00;
        outBuf[respLen++] = 0x01; // Class IN
        outBuf[respLen++] = (ttl >> 24) & 0xFF;
        outBuf[respLen++] = (ttl >> 16) & 0xFF;
        outBuf[respLen++] = (ttl >> 8) & 0xFF;
        outBuf[respLen++] = ttl & 0xFF;
        outBuf[respLen++] = (rdlen >> 8) & 0xFF;
        outBuf[respLen++] = rdlen & 0xFF;
    }
};
