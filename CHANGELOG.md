# Changelog

## 1.5.1 — 2026-12-09

### Added
- **Dual-stack IPv6 DNS support (Home mode)**: `DnsServer` now binds non-blocking `AF_INET6` (`IPV6_V6ONLY=1`) UDP/TCP sockets alongside IPv4 on port 53, `WifiManager` enables STA IPv6 in Home mode and surfaces `ipv6_local`/`ipv6_global` in `/api/stats`, the dashboard (`System & stats`), and serial `stats`, and `UpstreamManager` + `StatsManager` preserve exact IPv6 client endpoints (including `sin6_scope_id` for link-local `fe80::` replies) and device naming/filtering. IPv6 access is restricted to `::1`, link-local (`fe80::/10`), ULA (`fc00::/7`), and peers sharing Planck's `/64` global prefix (Home mode only).
- **Persistent query statistics**: `StatsManager` summary counters (`total`, `blocked`, `forwarded`, `cache_hits`, `local_dns`) now save atomically to `/stats.json` on LittleFS at most once every 15 minutes when dirty and before intentional reboots, with reset support via `POST /api/action` (`action: "reset_stats"`), dashboard **System & stats**, serial `resetstats`, and factory reset.
- **`HEAD /` support** in `WebDashboard` and **Prior Art & Inspiration** credits in `README.md`.

### Fixed
- **Home DHCP configuration on Arduino Core 3**: Replaced `WiFi.config(INADDR_NONE, ...)` with `WiFi.config(IPAddress(), ...)` in `WifiManager::startHomeMode()`, preventing `NetworkInterface::config()` from treating `255.255.255.255` as a static IP and bypassing DHCP.
- **Fast SD absence probe on boot**: Added a <25 ms SPI CMD0 presence check in `StorageManager` when no microSD card is inserted, avoiding Arduino `SD.begin()` retry timeouts during startup.

## 1.5.0 — 2026-12-08

### Added
- **Redesigned dashboard**, built for phones first (bottom tabs; a sidebar on wider screens), with light and dark themes:
  - **Overview**: protection status, lookups blocked since restart, pause for 5 minutes or an hour, update, and a shareable one-line insight.
  - **Who's tracking you**: recently blocked lookups grouped by company.
  - **Devices**: lookups and block rate per device since restart. Name devices from the dashboard.
  - **Activity**: the live lookup feed with filters, search and one-tap always allow / always block.
  - **Settings**: everything from the old tabs, as grouped lists with a sheet per setting.
- **First-run setup**: while the admin password is still the public default, the dashboard asks for new admin and hotspot passwords, Home or Travel, and the Wi-Fi to use. Setup without credentials is only accepted while the default is unchanged.
- **Session authentication, backup/restore, and OTA updates**: `POST /api/auth/login` issues short-lived `X-Session-Token` tokens (plus `POST /api/auth/logout`); authenticated UI controls also add JSON backup/restore (`GET /api/backup`, `POST /api/restore` — excluding passwords), browser firmware updates (`POST /api/ota`), paginated/filtered Activity queries (`GET /api/queries` with `X-Total-Count` and CSV/JSON export), and reset/coredump/cache telemetry (`coredump [clear]` in serial CLI; `cache_entries`, `cache_capacity`, `cache_evictions`, `blocklist_download_ok`, `blocklist_cache_save_ok`, `min_free_heap`, `loop_stack_hwm`, `reset_reason`, `coredump_present` in `/api/stats`).
- **Configurable blocklist feed registry & extended list syntax**: `/feeds.json` persists feed definitions (seeded from `BLOCKLIST_URLS` on first boot), and `extractBlocklistDomain` supports AdGuard/ABP `||domain^` rules (with safe modifiers), `*.wildcard` prefixes, and IPv6 sinkholes (`::` / `::1`) while skipping `@@||` exceptions.
- **CNAME cloaking defense, upstream TCP fallback & coalescing**: upstream answers inspect `CNAME` targets against the blocklist, identical in-flight queries coalesce onto a single upstream slot, and plain-UDP replies truncated with `TC=1` transparently retry over upstream TCP/53.
- `GET /api/devices` (per-device counters and blocked-domain tallies) and `POST /api/setup`. `/api/stats` also reports `version`, `setup_required`, and `authenticated`.

### Changed
- The dashboard lives in `web/index.html` and is gzipped into the firmware at build time (~33 KB served).
- New admin passwords must be at least 8 characters and can't be the default.
- **Encrypted DNS (DNS-over-TLS), on by default:** allowed lookups go to Cloudflare, Quad9, Google or AdGuard DNS over TLS on port 853, with the certificate checked against the built-in root CAs. A separate task on Core 0 keeps the connection open; whenever it's down, lookups go out as plain DNS immediately, and a TLS lookup with no reply in 1.5 s is resent as plain DNS (returning `SERVFAIL` if all upstream attempts time out). Switch and status in Settings (Upstream DNS); counters in `/api/stats` under `encrypted_dns`.
- **TLS, DNS cache, and transaction slots moved to PSRAM:** mbedTLS (encrypted DNS and the blocklist download) now allocates from PSRAM instead of internal RAM (`src/tls_memory.cpp`). The open encrypted-DNS connection was taking ~58 KB of internal RAM, which Wi-Fi needs for packet buffers. In Travel mode that cut forwarding to ~0.4 Mbit/s; it's now 6–8 Mbit/s to Cloudflare (most other sites still measure about 0.4 Mbit/s; the cause is still open), with ~110 KB+ internal RAM free (was ~68 KB). `UpstreamManager` in-flight slots and `DnsCache` fixed 512 B packet slabs also live in PSRAM, and DoT no longer needs to pause during blocklist downloads (`encrypted_dns.paused` stays `false`).
- **Travel mode no longer hides its own hotspot:** with no saved network in range, Planck kept retrying the last one, and each attempt swept every Wi-Fi channel, so phones and laptops couldn't find or join the hotspot. It now joins only networks a scan has just seen (case-sensitive SSID match), turns off the driver's own retry in Travel mode, and rescans every 15 s, slowing to every 2 minutes while nothing it knows is around.
- **`join` over USB accepts names with spaces** in quotes, such as an iPhone hotspot: `join "Sam's iPhone" password`.
- **A warning when lookups aren't encrypted:** if Planck has wanted TLS but sent plain DNS for 5 minutes (a network blocking port 853, say), the dashboard shows a banner saying so. The time isn't counted while encryption is off, a hotel sign-in page is open, or there's no Wi-Fi. `/api/stats` adds `encrypted_dns.plain_for_sec` and `encrypted_dns.paused`.
- Holding BOOT for 10 s now also restores the admin password from `config.h`, so a forgotten admin password can be reset (with the web-flasher image this brings back first-run setup).
- Finishing setup from the hotspot in Travel mode restarts Planck, so the new hotspot password applies right away instead of after the next restart.

- `DnsCache` upgraded to an $O(1)$ open-addressed hash table + intrusive LRU with a 128-slot PSRAM large-packet pool (up to 1,472 B packets), `(domain, QTYPE, QCLASS, RD/CD/DO)` keying, and RFC 2308 negative caching (`extractNegativeTTL`).
- Security & API hardening expanded: `GET /api/queries`, `GET /api/devices`, `GET /api/custom_dns`, `GET/POST /api/lists`, `POST /api/action`, `GET /api/backup`, `POST /api/restore`, `POST /api/ota`, and `top_blocked`/`top_queried`/`saved_networks` in `GET /api/stats` require `X-Session-Token` or `X-Admin-Password`; API endpoints enforce strict `Host` and `Origin` validation against DNS rebinding and CSRF in both modes (captive-portal probes in Travel mode now redirect to the AP's address, so the dashboard still opens there); UDP lookups are capped per source IP at 200/s with a 400-query burst, high enough for a router or Pi-hole forwarding a whole household; an in-flight lookup evicted when all slots are busy now gets `SERVFAIL` right away instead of no reply; leaving the hotspot for Home mode (first-run setup, the mode switch, BOOT, or the setup-fallback retry) now restarts the board instead of ending the hotspot live, which crashed it whenever a phone still had a request queued; and `include/validation_utils.h` centralizes domain, IPv4, HTTP, and password validators shared with native tests.
- Firmware builds enable `-Wall -Wextra` cleanly, and testing now covers host Unity tests (`test/test_native/test_main.cpp`), Node web dashboard & REST API parity tests (`test/test_web_js.mjs`), and a libFuzzer/ASan+UBSan parser fuzz harness (`test/fuzz/fuzz_parsers.cpp`) in CI alongside flash/RAM memory-budget gates.
- Earlier 1.5.0 notes — TLS/DNS cache/transaction slots in PSRAM (6–8 Mbit/s Travel throughput to Cloudflare, ~0.4 Mbit/s to most other sites, ~110 KB+ internal RAM free), non-blocking Travel Wi-Fi scanning (`15 s`–`2 min`), quoted `join` SSIDs, `plain_for_sec` warnings, 10 s BOOT credential reset, 2 × 1.75 MiB + 4.375 MiB flash partitioning, 64-bit `uptimeSeconds()`, and root-CA verified blocklist fetches remain part of 1.5.0.
- Settings and device names are kept in memory after the first read instead of being re-read from flash on every dashboard poll, and `StatsManager` aggregates top domains in PSRAM without holding its mutex.
- `/` answers clients that don't accept gzip (such as plain `curl`) with a short note instead of compressed bytes.
- The rename sheet says that a device name belongs to its IP address.
- The dashboard uses graphite with a single green accent (red stays for blocked) instead of violet gradients, in both themes.

- **Recommended board: the plain XIAO ESP32S3** (about US$7.50, ₹750–1,160 in India), tested with Planck. The Sense works too; Planck only uses its microSD slot.
- **Bigger storage for the blocklist cache:** the flash is split into two 1.75 MiB app slots and a 4.375 MiB (~4.4 MB) LittleFS (was 2 × 2.5 MB and 2.8 MB), so boards without a microSD card can cache up to 500k domains (with room for ~540k at 8 B/domain). The default lists are now about 300k domains (308,732 in November 2026), which nearly filled the old space. **Flashing this version erases saved settings once** (the storage moves), so setup runs again; the web installer erases anyway.

### Fixed
- Uptime-based times (device "last seen", the log window, query ages, blocklist update time) no longer go wrong after 49.7 days of uptime.
- Hardened DNS packet parsing (`parseQName` bounds/termination/label checks, `AA=1` & preserved `RD`, multi-answer min TTL), TCP/53 stream framing & idle timeouts, blocklist >255 B line-overflow handling, Travel open-network join password clearing, and serial `query` bounds checks; expanded host-side native unit tests and CI dashboard/JS checks.

## 1.4.0 — 2026-11-03 (first public release)

### Security
- Dashboard admin actions require the admin password in an `X-Admin-Password` header, including reading lists and settings (this used to leak the hotspot password). Failed logins are throttled per client: 1 s after each failure, 60 s after 5 in a row. Other websites can't send requests on your behalf.
- DNS names, Wi-Fi network names and IPs are escaped before the dashboard shows them, so a crafted DNS query or nearby network name can't run scripts in it.
- Upstream DNS transaction IDs are random, and replies must come from the resolver's port 53 and echo the question that was asked.
- The dashboard no longer pre-fills the default password.

### Added
- **Home Wi-Fi from the dashboard** (Settings → Home Wi-Fi): network, password and optional static IP, overriding `config.h`. Home mode is refused until it's configured. If a Home Wi-Fi entered there never connects, the Planck hotspot comes back after 60 s so it can be fixed.
- **Credential-free web flasher image**, built by `scripts/build_web_flasher.sh` from `config.example.h`. It starts as the `Planck` hotspot.
- **Denser default blocklist:** StevenBlack + HaGeZi Multi PRO, ~276k unique domains (was ~78k). HaGeZi's wildcard entries also cover subdomains. This catches ad networks StevenBlack misses (e.g. Smadex).
- **Blocklist mirrors:** each list is fetched from jsDelivr first and GitHub raw as fallback, for networks that can't reach one of them.
- Your own blocklist entries now also block subdomains, like the downloaded lists.
- **31 host-side unit tests** (`pio test -e native`) and a GitHub Actions workflow that runs them and builds the firmware.

### Fixed
- Large DNS replies (1,025–1,232 bytes, e.g. some TXT and DNSSEC answers) reached clients cut off and malformed. Replies that are still too large are now passed on as valid truncated (TC) replies.
- Timers (DNS cache, pause, portal bypass) are safe across the 49.7-day `millis()` rollover; pause and bypass are capped at 7 days.
- Incomplete or stalled blocklist downloads are rejected instead of replacing a good list, and a failed source keeps the current list.
- "Reload" runs in a background task instead of freezing the dashboard and serial console.
- Saving or loading a large blocklist cache (2+ MB) no longer trips the 20 s task watchdog and reboots the board.
- The blocklist build buffer is sized once from free PSRAM instead of growing with realloc, which could need the old list, the new buffer and a copy at the same time.
- Saving Settings before the form had loaded could blank the upstream DNS servers and the hotspot password.
- "+ Allow" / "+ Block" silently skipped a domain that was a substring of an existing entry.
- Joining Wi-Fi from the dashboard sent the admin password as the Wi-Fi password.
- The LED no longer pulses while a microSD card is mounted (GPIO 21 is also the SD chip-select).
- The serial `query` command always timed out; it now queries the local DNS server over loopback.
- Free-heap figures counted PSRAM; they now show internal RAM.
- Status badges in the live query log no longer wrap onto two lines.
- Confirmation prompts work inside iOS's Captive Wi-Fi sheet. It silently cancels browser `confirm()` dialogs, which made "Switch to Home Mode" and other confirmed actions do nothing during phone setup.
- Status messages are a solid toast pinned to the top of the screen, so they're readable and visible on phones even when scrolled down.
- Joining a network from the dashboard replies before the board connects, and says the phone may drop off for a few seconds. The hotspot has to move to the upstream network's channel, which used to cut the request off with no feedback.
- The first blocklist download retries after 1 minute instead of 10 when there's no list yet.
- Phones no longer zoom the page when tapping a text field.
- The web installer offers to erase the board before flashing.

### Docs
- `FEATURES.md` describes what the firmware actually does, and the README no longer makes unmeasured performance claims.

Earlier versions (1.0–1.3) were developed privately.
