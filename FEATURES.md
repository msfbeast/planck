# ⚡ Planck — Feature Overview

**Planck** is a thumb-sized DNS ad blocker and pocket travel router built on the **Seeed Studio XIAO ESP32-S3** (dual-core Xtensa LX7 @ 240 MHz, 8 MB Octal PSRAM, 8 MB Flash), about US$7.50. The XIAO ESP32-S3 Sense also works and adds a microSD slot.

> Performance figures marked *unmeasured* are design targets, not benchmarks.

---

### 1. Two Operating Modes

| Feature | **Home DNS Mode** | **Pocket Travel Hotspot Mode** |
| :--- | :--- | :--- |
| **Primary Use Case** | Whole-home DNS filter on your existing Wi-Fi. | Hotels, cafés, airports, trains. |
| **Network Setup** | Joins your Wi-Fi, set in the dashboard (Settings → Home Wi-Fi) or in `config.h`, with an optional static IP. | Runs its own access point (`Planck`, channel 6, up to 8 clients) and shares an upstream Wi-Fi via lwIP NAPT. |
| **Device Configuration** | Point your router's (or each device's) DNS at Planck. | Join the `Planck` Wi-Fi — its DHCP hands out `192.168.4.1` as the only DNS server. |
| **Speed Impact** | Only DNS lookups pass through Planck; web traffic goes straight to your router. | All traffic is routed through Planck's single 2.4 GHz radio, which is shared between both links. Slow: about 0.4 Mbit/s to most sites in testing (4–8 Mbit/s to Cloudflare). |
| **Ad & Tracker Blocking** | Every device that uses Planck for DNS. | Every device on the hotspot. |

Switch modes from the dashboard, the serial console (`mode`), or by holding the BOOT button for 3 s. Home mode is only offered once Home Wi-Fi is configured, and if a Home Wi-Fi entered in the dashboard never connects, the hotspot comes back after 60 s so it can be fixed.

---

### 2. DNS Engine
* **Dedicated FreeRTOS task**: UDP and TCP port 53 server, priority 5, pinned to Core 1 (restricted to local LAN / hotspot clients and loopback). Arduino's main loop (web dashboard, serial console, Wi-Fi management) also runs on Core 1 at lower priority, so DNS always pre-empts it; DNS-over-TLS and blocklist downloads run on Core 0.
* **Asynchronous forwarding**: Up to 128 queries in flight (table stored in PSRAM) with automatic coalescing of duplicate in-flight lookups. Each is sent over DNS-over-TLS when available, else plain UDP to Cloudflare (`1.1.1.1`); on a 1.5 s timeout it fails over to plain UDP primary/fallback (`9.9.9.9`) and upgrades truncated (`TC=1`) plain-UDP replies to upstream TCP/53 (up to 4,096 bytes), returning `SERVFAIL` if all attempts time out. Replies up to 4,096 bytes are delivered to TCP clients (UDP answers stay within 1,472 bytes).
* **CNAME cloaking & spoofing protection**: Upstream transaction IDs are random, the UDP source port rotates periodically, and replies must match the expected transport/resolver (`DoT` vs port 53) and echo the original question (`QNAME`, `QTYPE`, and `QCLASS`). `CNAME` chains in answer records are inspected against the blocklist and sinkholed if they point to a blocked tracker.
* **Encrypted DNS (DNS-over-TLS)**: On by default. Allowed lookups go to Cloudflare, Quad9, Google or AdGuard DNS over TLS (port 853, certificate checked against built-in root CAs), with mbedTLS buffers allocated in PSRAM so the connection stays up without starving Wi-Fi. Best effort: when TLS isn't up or a captive portal is active, lookups go out as plain DNS rather than wait.
* **512-entry PSRAM cache**: Fixed PSRAM slab (~607 KB) with an $O(1)$ open-addressed hash table, 128 large-packet slots (up to 1,472 B), and intrusive LRU eviction, keyed by `(domain, QTYPE, QCLASS, RD/CD/DO)`. Answers are kept for their minimum upstream TTL (5 s – 24 h) and `NXDOMAIN`/`NODATA` responses are negative-cached per RFC 2308 SOA `MINIMUM` (clamped 5–300 s), with remaining TTLs adjusted dynamically across answer, authority, and non-OPT additional records.
* **Sinkholing**: Blocked `A` queries get `0.0.0.0`, `AAAA` queries get `::`, and other types get an empty `NOERROR` answer, all with `AA=1`, preserved `RD`, and a 60 s TTL.

---

### 3. PSRAM Blocklist Engine
* **64-bit FNV-1a hash index**: Each domain is stored as an 8-byte hash in a sorted PSRAM array and looked up by binary search — no strings kept in memory.
* **Capacity & feed registry**: Feed configurations are persisted in `/feeds.json` (seeded from `BLOCKLIST_URLS` on first boot), shipping with StevenBlack unified hosts + HaGeZi Multi PRO, about 300,000 unique domains (~2.5 MB of PSRAM). The stream parser handles hosts format, plain domain lists, AdGuard/ABP `||domain^` rules (safe modifiers only, skipping `@@||` exceptions), `*.wildcard` prefixes, and IPv6 sinkholes (`::` / `::1`). Each feed supports mirrors (jsDelivr first, GitHub raw fallback), and the build buffer sizes from free PSRAM up to 500,000 entries (fitting within the 4.375 MiB LittleFS partition).
* **Subdomain matching**: Blocking `example.com` also blocks `ads.example.com` (toggleable); single-label TLDs and common 2-label public suffixes (e.g. `co.uk`, `com.au`, `eu.org`) are exempt from wildcard parent matching.
* **Allowlist & custom blacklist**: Stored atomically in flash; the allowlist always wins (including subdomains).
* **Double-buffered updates**: Every 24 h (retry every 10 min on failure) a new list is streamed over HTTPS (verified against ESP-IDF's built-in root CA bundle) into a second buffer, sorted, de-duplicated and swapped in, so lookups keep working during the update; `/api/stats` and the dashboard report download and flash-cache save status (`blocklist_download_ok`, `blocklist_cache_save_ok`).
* **Instant blocking after reboot**: The last list is cached atomically (with a CRC32 check) to the microSD card, or to internal flash if no card is present, and loaded before Wi-Fi connects.

---

### 4. Pocket Travel & Captive Portals
* **Saved networks**: Up to 5 upstream Wi-Fi profiles in flash (`/travel_networks.json`). When disconnected, Planck scans every 15 s (backing off up to 2 min while no saved network is in range) and joins the strongest saved network.
* **Captive portal detection**: Once connected upstream, Planck fetches `connectivitycheck.gstatic.com/generate_204` every 45 s; any response other than `204` flags a captive portal on the dashboard.
* **5-minute portal bypass**: One click (or serial `portal`) temporarily turns off blocking so hotel login pages that depend on trackers still work.
* **Offline redirect**: While no upstream is connected, `A` lookups resolve to `192.168.4.1` and other types return `NODATA`, so clients' "sign in to network" pop-up opens Planck's dashboard to pick a network.

---

### 5. Local DNS Records
* **Custom hostnames**: Map names like `nas.home` or `printer.lan` to LAN IPv4 addresses (up to 128 records).
* **Answered first**: Local records are checked from RAM before the blocklist and never reach the upstream resolver (`A` returns the mapped IP; other types return `NODATA`).
* **Management**: Add or delete (re-adding a name replaces it) from the dashboard, the REST API (`/api/custom_dns`), or serial `hosts add|del`.

---

### 6. Web Dashboard
* **Built-in web server**: `http://planck.local` in Home mode, or the device IP (`192.168.1.53` / `192.168.4.1`). One self-contained page (no internet needed), served gzipped (~33 KB), phone-first with a desktop sidebar layout and light/dark themes.
* **First-run setup**: While the admin password is still the public default (`admin123`), the dashboard opens a three-step setup: new admin and hotspot passwords, Home or Travel, and the Wi-Fi to use.
* **Overview**: Protection status (protected, paused, updating, offline), lookups blocked since restart, block rate, devices seen, blocklist size, pause / resume / update, and captive-portal sign-in banners.
* **Who's tracking you**: Blocked lookups from the 2,000-entry rolling log, grouped by company with a table of ~50 ad and tracking companies; other domains are grouped by site.
* **Devices**: Lookups and block rate per device since restart (up to 32), and what each tried to reach lately. Devices are named in the dashboard (the DHCP server keeps no hostnames); unnamed ones show their IP.
* **Activity**: Paginated, filterable lookup feed (`/api/queries` with status, device, and search filters + CSV/JSON export). Tap one to always allow or always block it.
* **Stats, Backup & OTA**: Persistent summary counters (total, blocked, local, forwarded, and cache hits saved periodically to flash when changed and before restarts, with a dashboard/serial reset option), cache-hit rate and slot occupancy (`cache_entries`/`cache_capacity`), top 10 blocked and queried domains (when unlocked), free RAM / min-free RAM / PSRAM, loop stack headroom, last reset reason & flash coredump indicator, device IPv4/IPv6 addresses, JSON settings/list backup & restore (`/api/backup`, `/api/restore`), and browser OTA firmware upload (`/api/ota`) under Settings → System & stats.
* **Admin protection**: Settings, lists, custom DNS, activity logs (`/api/queries`), per-device breakdowns (`/api/devices`), backup/restore, OTA updates, `top_*` stats, and post-setup Wi-Fi scans (`/api/wifi/scan`) authenticate with an `X-Session-Token` (issued by `POST /api/auth/login`) or `X-Admin-Password`. All JSON `POST` endpoints require `Content-Type: application/json`, failed logins are rate-limited, and `Host`/`Origin` validation blocks cross-site requests and DNS rebinding.

---

### 7. Battery & Power
* **LiPo monitoring**: Reads battery voltage on GPIO 1 (A0) through a 2:1 divider and reports a percentage (linear between 3.2 V and 4.2 V).
* **Low-power mode**: A manual toggle (dashboard, serial `power`, or saved setting) that drops the CPU to 160 MHz and lowers Wi-Fi transmit power (and skips 6 s DoT keepalives).

---

### 8. Hardware Controls & Serial Console
* **BOOT button**:
  * **Hold 3 s** — switch between Home and Travel mode.
  * **Hold 10 s** — reset Wi-Fi: clears saved travel networks and the dashboard Home Wi-Fi, restores the default hotspot name and password and the `config.h` admin password, and restarts in Home mode (Travel mode if `config.h` has no Wi-Fi details). With the web-flasher image this brings back first-run setup, so it is also the fix for a forgotten admin password. Lists and local records are kept.
* **Activity LED**: Blinks on blocked queries — automatically disabled when a microSD card is inserted, because they share GPIO 21.
* **Serial console (115200 baud)**: `stats`, `mode`, `portal`, `battery`, `scan`, `join`, `power`, `log`, `hosts`, `query`, `lookup`, `top`, `reload`, `pause`, `resume`, `coredump`, `resetstats`, `probe`, `reboot`, `help`.

---

### 9. Browser Web Flasher
* `docs/index.html` is an ESP Web Tools page for flashing Planck from Chrome or Edge without installing PlatformIO.
* `docs/firmware.factory.bin` is built by `scripts/build_web_flasher.sh` from `config.example.h`, so it contains **no home Wi-Fi credentials** and boots in Travel mode: join `Planck` (`Planck123`) and open `http://192.168.4.1` to set it up. The script refuses to publish an image that contains Wi-Fi values from your private `config.h`.
* For Home DNS mode, enter your Wi-Fi in the dashboard (Settings → Home Wi-Fi) and switch modes — no rebuild needed.
