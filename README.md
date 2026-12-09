<h1 align="center">⚛️ Planck</h1>

<p align="center">A thumb-sized DNS ad blocker for your whole network, and a pocket hotspot that ad-blocks hotel Wi-Fi.</p>

<p align="center"><a href="https://msfbeast.github.io/planck/"><b>Website &amp; Web Installer</b></a> · <a href="https://github.com/msfbeast/planck/releases/latest"><b>Download</b></a> · <a href="FEATURES.md">Features</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="CONTRIBUTING.md">Contributing</a></p>

<p align="center"><a href="https://github.com/msfbeast/planck/actions/workflows/ci.yml"><img src="https://github.com/msfbeast/planck/actions/workflows/ci.yml/badge.svg" alt="CI"></a></p>

<p align="center"><img src="docs/social-preview.png" width="720" alt="Planck: blocks ads for your whole network, and ad-blocks hotel Wi-Fi from your pocket"></p>

Planck is free, open source firmware for the **Seeed Studio XIAO ESP32S3** (ESP32-S3R8: dual-core 240 MHz Xtensa LX7, 8 MB Octal PSRAM, 8 MB flash, 2.4 GHz Wi-Fi), about US$7.50 or ₹750–1,160 in India. The XIAO ESP32S3 Sense works too and adds a microSD slot. Flash it from your browser, no toolchain needed.

Named after the **Planck length**, the smallest meaningful length in physics, Planck runs a network-wide DNS blocker on a board the size of a postage stamp. It operates in two modes: a **Home DNS Server** for your whole network (~300,000 blocked domains by default) and a **Pocket Travel Hotspot** with lwIP NAPT and hotel captive portal bypass.

See [FEATURES.md](FEATURES.md) for a concise overview of what the firmware does today.

---

## ✨ Features

- **Dedicated DNS Task**:
  - Runs in a FreeRTOS task pinned to CPU Core 1 at priority 5. Arduino's `loop()` (web dashboard, serial CLI, Wi-Fi management) also runs on Core 1 at a lower priority, so DNS always pre-empts it. DNS-over-TLS and background blocklist downloads run on Core 0.
  - Exact and subdomain block matching by binary search over sorted 64-bit FNV-1a hashes in PSRAM (lookup time not yet benchmarked).
  - Supports standard UDP Port 53 and RFC 1035 TCP Port 53 (for large responses / truncation), restricted to local/AP clients (the `192.168.4.0/24` hotspot subnet + loopback in Travel mode; local/private LAN subnets + loopback in Home mode).
- **Asynchronous Non-Blocking Upstream Forwarding**:
  - Remaps DNS transaction IDs using a 128-slot state table in PSRAM and coalesces identical concurrent client queries onto the same in-flight transaction.
  - Never blocks the event loop waiting for upstream servers.
  - Sends each query over DNS-over-TLS when up, else plain UDP to the Primary upstream (`1.1.1.1`), failing over to the Fallback (`9.9.9.9`) after 1.5 s without a reply and returning `SERVFAIL` if all attempts time out. If a plain-UDP reply arrives truncated (`TC=1`), upgrades to upstream TCP/53 to fetch the complete response (up to 4,096 B).
  - Inspects `CNAME` chains in upstream answers (CNAME cloaking defense) and sinkholes the response when a target alias resolves to a blocklisted domain.
  - Uses random upstream transaction IDs, rotates the UDP source port periodically, and only accepts replies from the expected transport and configured resolver (`DoT` vs port 53) that echo the original question (`QNAME`, `QTYPE`, `QCLASS`).
- **Encrypted DNS (DNS-over-TLS, on by default)**:
  - Allowed lookups go to the resolver over TLS on port 853, so your ISP or a hotel network can't read or change them. The certificate is checked against the built-in root CAs and the resolver's name (e.g. `cloudflare-dns.com` for `1.1.1.1`).
  - Works with Cloudflare (`1.1.1.1`, also the `.2` security and `.3` family variants), Quad9 (`9.9.9.9`), Google (`8.8.8.8`) and AdGuard DNS (`94.140.14.14`). Other resolvers get plain DNS.
  - Runs on its own task on Core 0 and keeps one connection open (a TLS handshake takes about 2 s on this chip), with a small keepalive lookup after 6 s idle in standard power mode (Cloudflare closes idle connections after about 10 s; keepalives are skipped in low-power mode). mbedTLS allocates from PSRAM (`src/tls_memory.cpp`) so the open connection doesn't starve Wi-Fi packet buffers or need to pause during blocklist downloads.
  - Best effort, never at the cost of DNS: while the connection is down (starting up, reconnecting, port 853 blocked, or behind a hotel sign-in page) lookups go out as plain DNS straight away, and a TLS lookup that gets no reply in 1.5 s is resent as plain DNS. The dashboard shows which is in use (Settings → Upstream DNS).
  - Measured on a home network: median 40 ms, 90th percentile 115 ms for uncached lookups.
- **In-Memory PSRAM LRU Cache**:
  - Caches up to 512 upstream responses (including `NXDOMAIN` / `NODATA` negative responses per RFC 2308 SOA `MINIMUM`, clamped to 5–300 s) in a PSRAM slab with an $O(1)$ open-addressed hash table, keyed by `(domain, QTYPE, QCLASS, RD/CD/DO)`. Supports answers up to 1,472 bytes via a 128-slot PSRAM large-packet pool and adjusts remaining TTLs across answer, authority, and non-OPT additional records.
- **Blocklist Engine (~300,000 domains by default)**:
  - Default lists: [StevenBlack unified hosts](https://github.com/StevenBlack/hosts) + [HaGeZi Multi PRO](https://github.com/hagezi/dns-blocklists) (wildcard format: each entry also blocks its subdomains). Feed definitions are persisted in `/feeds.json` (seeded from `BLOCKLIST_URLS` on first boot). Together they block about 300k unique domains (308,732 in November 2026) in ~2.5 MB of PSRAM.
  - Each list has mirrors: jsDelivr's CDN first, GitHub raw as fallback, so a network that can't reach one still gets the list.
  - True stream-parser: reads line-by-line over root-CA-verified HTTPS directly into 64-bit hashes without buffering the raw file into RAM, accepting hosts entries, plain domains, AdGuard/ABP `||domain^` rules (with safe modifiers), `*.wildcard` prefixes, and IPv6 sinkholes (`::` / `::1`) while skipping `@@||` exceptions. The build buffer is sized once from free PSRAM (up to 500k entries so the cache fits the 4.375 MiB LittleFS partition) and shrunk after deduplication.
  - Double-buffering atomic swap: DNS resolution keeps working during the 24-hour background refresh (running in its own task on Core 0), and `/api/stats` surfaces `blocklist_download_ok` and `blocklist_cache_save_ok`.
  - Dual persistent cache (MicroSD card or LittleFS fallback) written atomically with CRC32 verification for instant blocking after reboot before Wi-Fi even connects.
- **User Allowlist & Custom Blacklist**:
  - Saved atomically to LittleFS.
  - Allowlist always wins (bypasses all blocking, including subdomains).
- **Live Activity Feed**:
  - The last 50 lookups, refreshed every few seconds, with the device that asked, the company behind blocked trackers, and All / Blocked / Allowed filters plus search.
  - Tap a lookup to always allow or always block it.
- **Local Custom DNS Records (Custom Hosts)**:
  - Map friendly hostnames (`nas.home` &rarr; `192.168.1.100`, `router.home` &rarr; `192.168.1.1`) directly from the dashboard or serial CLI (up to 128 records).
  - Answered locally before the blocklist (`A` with the configured IP, other types with `NODATA`), never forwarded upstream, and saved atomically to LittleFS (`/custom_dns.json`).
- **Phone-first Web Dashboard (Port 80)**:
  - Overview: protection status, lookups blocked since restart, pause (5 min / 1 hour) and update buttons.
  - **Who's tracking you**: recently blocked lookups grouped by company (Google, Meta, Samsung, …), from the 2,000-lookup rolling log in PSRAM.
  - **Devices**: lookups and block rate per device since restart. Name devices yourself; unnamed ones show their IP.
  - First-run setup replaces the default admin password and sets the hotspot password, mode and Wi-Fi in three steps.
  - Light and dark themes, self-contained (no internet needed), served gzipped (~33 KB).
  - REST API at `/api/stats`, `/api/auth/login`, `/api/auth/logout`, `/api/queries` (paginated with filters & `X-Total-Count`), `/api/devices`, `/api/lists`, `/api/action`, `/api/custom_dns`, `/api/wifi/scan`, `/api/setup`, `/api/backup`, `/api/restore`, and `/api/ota`.
  - Admin endpoints (settings, lists, custom DNS, activity logs, device details, backups/restore, OTA updates, and post-setup Wi-Fi scans) authenticate via short-lived `X-Session-Token` (issued by `POST /api/auth/login`) or `X-Admin-Password`. State-changing endpoints enforce `Content-Type: application/json`, strict `Host`/`Origin` validation (anti-CSRF/DNS-rebinding), and per-IP failed-login throttling.
- **Hardware Integration & Robustness**:
  - Hardware Task Watchdog (TWDT) enabled on both cores.
  - User LED pulse on blocked queries (GPIO 21, active low, toggleable). Automatically disabled when a microSD card is mounted, because GPIO 21 is also the SD chip-select.
  - Wi-Fi power saving disabled (`WIFI_PS_NONE`) to keep response latency low.
  - Automatic Wi-Fi reconnection and SNTP wall-clock sync (`pool.ntp.org` / `time.cloudflare.com`).

---

## 🏗️ Hardware Architecture & Memory Allocation

The **ESP32-S3R8** features ~320 KB usable internal SRAM and 8 MB Octal PSRAM. Planck balances performance and memory as follows:

| Component | Storage Location | Memory Used | Trade-Off & Design Rationale |
| :--- | :--- | :--- | :--- |
| **Blocklist Hashes (Active)** | 8MB Octal PSRAM | ~2.5 MB (~300k domains, default lists) | 64-bit FNV-1a hashes take 8 bytes/domain. Binary search needs about 19 comparisons ($O(\log N)$). |
| **Blocklist Rebuild Buffer** | 8MB Octal PSRAM | Sized from free PSRAM, up to 500k entries (4.0 MB) | Atomic pointer swap: lookups keep using the old list while the new one is downloaded and sorted, and 500k fits in 4.375 MiB flash. |
| **DNS LRU Cache** | 8MB Octal PSRAM | ~607 KB (512 entries + 128 large slots) | Fixed slab + $O(1)$ hash index and 1,472 B large-packet pool without PSRAM fragmentation or internal SRAM use. |
| **Rolling Query Log** | 8MB Octal PSRAM | ~152 KB (2,000 entries) | Enables Top 10 and per-device analytics without internal heap fragmentation. |
| **In-Flight Transaction Table** | 8MB Octal PSRAM | ~227 KB (128 slots; ~260 KB with waiters & TCP) | Each slot keeps a 1,500-byte copy of the query for DoT/TCP/fallback retry without consuming internal DRAM. |
| **DoT Queues & TLS Heap** | 8MB Octal PSRAM | ~147 KB queues/frame buffer + ~58 KB mbedTLS | `src/tls_memory.cpp` routes mbedTLS allocations to PSRAM so TLS never starves Wi-Fi packet buffers. |
| **Free Internal Heap** | Internal SRAM | ~110 KB+ typical at runtime (see `free_heap` in `/api/stats`) | Preserved for lwIP sockets, Wi-Fi DMA buffers, and web server requests. |
| **Flash Partitioning** | 8MB SPI Flash | 2 × 1.75 MiB App / 4.375 MiB LittleFS | The firmware is ~1.46 MB (~1.40 MiB), leaving ~364 KB headroom per OTA slot (second slot reserved for browser/OTA updates). The 4.375 MiB LittleFS holds the blocklist cache (8 bytes/domain, room for ~540k domains) on boards without a microSD card. |

---

## 📁 Project Structure

```
planck/
├── platformio.ini              # PlatformIO build & native test configuration
├── partitions_8MB.csv          # Optimized 8MB partition table (2 × 1.75 MiB App + 4.375 MiB LittleFS)
├── .gitignore                  # Git ignore rules (ignores config.h, dashboard_html.h & build artifacts)
├── README.md                   # Full documentation & setup guide
├── FEATURES.md                 # Concise feature overview
├── CHANGELOG.md · CONTRIBUTING.md · SECURITY.md · LICENSE · NOTICE
├── .github/workflows/ci.yml    # Dashboard/JS checks, native & fuzz tests + firmware & flasher builds
├── test/
│   ├── shims/Arduino.h         # Portable minimal host shim for native unit tests
│   ├── test_native/test_main.cpp # Host-side Unity unit tests (pio test -e native)
│   ├── fuzz/fuzz_parsers.cpp   # libFuzzer / standalone ASan+UBSan parser fuzz target
│   └── test_web_js.mjs         # Node web dashboard JS & REST API parity test suite
├── docs/                       # Website with the browser web flasher (index.html, manifest.json, firmware.factory.bin)
├── web/
│   └── index.html              # The dashboard (gzipped into the firmware at build time)
├── scripts/
│   ├── build_web_flasher.sh    # Builds the credential-free flasher image
│   └── embed_dashboard.py      # Pre-build step: web/index.html -> include/dashboard_html.h
├── include/
│   ├── config.example.h        # Example template with Wi-Fi & DNS settings
│   ├── config.h                # Your local credentials & settings (gitignored)
│   ├── dashboard_html.h        # Generated gzipped dashboard header (gitignored)
│   ├── version.h               # Firmware version macro (PLANCK_VERSION)
│   ├── fnv1a.h                 # 64-bit FNV-1a hash implementation
│   ├── time_utils.h            # Wrap-safe millis() helpers and timer clamps
│   ├── uptime.h                # 64-bit esp_timer uptime helper
│   ├── validation_utils.h      # Shared domain, IPv4/IPv6, HTTP header, and password validators
│   ├── dns_client_addr.h       # Dual-stack IPv4/IPv6 client identity & reply endpoint helpers
│   ├── blocklist_parser.h      # Line-by-line hosts, domain, ABP, and IPv6 extractor
│   ├── domain_match.h          # Binary search + subdomain/TLD guard matching
│   ├── dns_protocol.h          # DNS wire packet parsing & response builder
│   ├── dns_cache.h             # LRU response cache with TTL management
│   ├── storage_manager.h       # LittleFS & MicroSD dual-backend atomic storage manager
│   ├── stats_manager.h         # Query metrics & rolling analytics in PSRAM
│   ├── dot_client.h            # Core 0 DNS-over-TLS persistent client
│   ├── upstream_manager.h      # Non-blocking async upstream transaction router
│   ├── blocklist_manager.h     # Verified HTTPS stream downloader & binary search engine
│   ├── dns_server.h            # Port 53 UDP/TCP server pinned to Core 1
│   ├── wifi_manager.h          # Home (STA) & Travel (AP+STA, NAPT) Wi-Fi, mDNS, SNTP
│   ├── battery_manager.h       # LiPo voltage monitor & low-power mode
│   └── web_dashboard.h         # Port 80 responsive web UI & REST API
└── src/
    ├── main.cpp                # Boot banner, hardware watchdog, serial CLI, task setup
    ├── tls_memory.cpp          # Overrides mbedTLS allocator to use PSRAM
    ├── storage_manager.cpp     # Atomic flash/SD cache & settings persistence
    ├── stats_manager.cpp       # PSRAM aggregation & top-domain calculation
    ├── dns_cache.cpp           # Fixed-slab LRU cache implementation
    ├── dot_client.cpp          # Persistent DNS-over-TLS task & framing
    ├── upstream_manager.cpp    # Socket I/O, transport binding & ID remapping
    ├── blocklist_manager.cpp   # Verified HTTPS line-by-line stream parser & deduplication
    ├── dns_server.cpp          # Dual-protocol DNS server task & LAN/AP ACL
    ├── wifi_manager.cpp        # Wi-Fi modes, saved networks, captive portal check
    ├── battery_manager.cpp     # Battery ADC & CPU/TX power scaling
    └── web_dashboard.cpp       # Web UI & REST endpoints
```

---

## 🚀 Quick Start Guide

### 1. What you need

**Hardware**

| Item | Notes |
|---|---|
| [Seeed Studio XIAO ESP32S3](https://www.seeedstudio.com/XIAO-ESP32S3-p-5627.html) | Recommended. About US$7.50, or ₹750–1,160 in India. Comes with the Wi-Fi antenna; attach it, the board has no built-in one. Tested with Planck. |
| *(Or)* [XIAO ESP32S3 Sense](https://www.seeedstudio.com/XIAO-ESP32S3-Sense-p-5639.html) | The same board plus a camera and microSD expansion board, at about twice the price. Planck uses only the microSD slot, and only if a card is inserted. |
| USB-C data cable | For flashing and power. Charge-only cables won't show up in the installer. |
| USB power source | A phone charger, or a USB port on your router. |
| *(Optional)* microSD card, FAT32 | Only with the Sense expansion board. Without it, the blocklist cache lives in internal flash, which has room for it. |
| *(Optional)* 3.7 V LiPo battery | Solder to the `BAT` pads for a pocket hotspot. For the battery gauge, add a 2:1 divider (e.g. two 100 kΩ resistors) to `A0` / GPIO 1. |

**Won't work:** ESP32 boards without 8 MB PSRAM (e.g. ESP32-C3, most plain ESP32 dev kits). Other ESP32-S3 boards with 8 MB PSRAM may work with pin changes in `config.h`.

**Software** (only for building from source; the [Web Installer](https://msfbeast.github.io/planck/) needs just Chrome or Edge)
- [PlatformIO Core](https://platformio.org/install/cli) or PlatformIO IDE for VS Code.

### 2. Configure Credentials
The Wi-Fi details in `config.h` are optional: you can leave the placeholders and set Home Wi-Fi later from the dashboard (Settings → Home Wi-Fi), which overrides `config.h`. With the placeholders, Planck starts as the `Planck` hotspot.

1. Copy `include/config.example.h` to `include/config.h` (gitignored, so you must create it before building from a fresh clone):
   ```bash
   cp include/config.example.h include/config.h
   ```
2. Edit `include/config.h` to match your home network:
   ```cpp
   #define WIFI_SSID             "MyHomeWiFi"
   #define WIFI_PASSWORD         "SecretWiFiPassword"

   // Set a fixed static IP outside your router's DHCP pool or reserve it
   #define STATIC_IP_ENABLED     true
   #define STATIC_IP             192, 168, 1, 53
   #define STATIC_GATEWAY        192, 168, 1, 1
   #define STATIC_SUBNET         255, 255, 255, 0

   // Admin password for web UI controls
   #define ADMIN_PASSWORD        "mySecurePassword123"
   ```

### 3. Build & Flash
Connect your Seeed XIAO ESP32S3 via USB-C and run:

```bash
# Build firmware
pio run

# Flash to device
pio run --target upload

# Open serial monitor at 115200 baud
pio device monitor
```

### Alternative: Browser Web Flasher
`docs/index.html` is an [ESP Web Tools](https://esphome.github.io/esp-web-tools/) page that flashes `docs/firmware.factory.bin` from Chrome or Edge, with no PlatformIO install.

- The flasher image is built from `config.example.h`, never from your private `config.h`, so it contains **no home Wi-Fi credentials** and boots in **Travel mode**. Join the `Planck` Wi-Fi (`Planck123`) and open `http://192.168.4.1`. A three-step setup asks for a new admin password and hotspot password, Home or Travel, and the Wi-Fi to use.
- **Home DNS mode without rebuilding**: pick "At home" during setup, or later in Settings → Mode. Planck joins your Wi-Fi; reconnect your phone to it and open `http://planck.local`. A static IP (Settings → Home Wi-Fi) is recommended so your router can always find Planck.
- If the Home Wi-Fi saved in the dashboard never connects (for example a mistyped password), Planck brings the `Planck` hotspot back after 60 seconds so you can fix it at `http://192.168.4.1`. Holding the BOOT button for 3 seconds also switches back to Travel mode.
- To refresh the image after code changes, run:

```bash
./scripts/build_web_flasher.sh
```

The script builds from a temporary copy of the tracked sources and refuses to write the image if any Wi-Fi value from your `config.h` appears in it.

### 4. Interactive Serial CLI Commands
Planck includes a real-time serial terminal shell over USB serial (e.g. `/dev/cu.usbmodem*` on macOS, `/dev/ttyACM0` on Linux, `COMx` on Windows, or `pio device monitor`) at 115200 baud:

| Command | Description | Example |
| :--- | :--- | :--- |
| `stats` / `s` | Displays full system telemetry, uptime, free SRAM & PSRAM, and DNS hit counters | `stats` |
| `mode [home\|travel]` | Displays or switches operating mode | `mode travel` |
| `portal [sec\|off]` | Enables 5-minute captive portal login bypass (passes all DNS through) | `portal 300` |
| `battery` / `bat` | Displays LiPo battery voltage and charge percentage | `battery` |
| `scan` | Scans 2.4GHz channels for nearby Wi-Fi networks | `scan` |
| `join <ssid> [pass]` | Connects to upstream Wi-Fi in travel mode (quote names with spaces) | `join "Sam's iPhone" secret` |
| `power [on\|off]` | Toggles low-power mode (160MHz CPU + 11dBm Wi-Fi TX power) | `power on` |
| `log [N]` | Displays the last N real-time DNS queries (client IP, domain, status) | `log 20` |
| `hosts` | Lists all local custom DNS records | `hosts` |
| `hosts add <domain> <ip>` | Adds or updates a local custom DNS mapping | `hosts add nas.home 192.168.1.100` |
| `hosts del <domain>` | Deletes a local custom DNS mapping | `hosts del nas.home` |
| `lookup` / `test <domain>` | In-memory blocklist lookup showing blocked/allowed status | `lookup doubleclick.net` |
| `query <domain>` | Sends a live RFC 1035 UDP Port 53 DNS query to test end-to-end resolution | `query google.com` |
| `top` | Prints top 10 blocked and queried domain tables | `top` |
| `reload` | Manually triggers fresh HTTPS blocklist download & rebuild | `reload` |
| `pause <sec>` | Pauses ad-blocking for N seconds (e.g. 300 for 5 min) | `pause 300` |
| `resume` | Resumes ad-blocking immediately | `resume` |
| `coredump [clear]` | Prints stored ESP32 flash coredump metadata or erases it | `coredump` |
| `resetstats` | Resets cumulative query counters and clears query logs & flash stats | `resetstats` |
| `probe <ip>` | Sends a lightweight UDP test packet to verify subnet reachability | `probe 192.168.1.10` |
| `reboot` | Soft-restarts the ESP32 | `reboot` |
| `help` / `?` | Shows available CLI commands | `help` |

---

## ✈️ Pocket Travel Mode (Portable Ad-Blocking Hotspot)

Planck features a dedicated **Pocket Travel Mode** designed for hotels, cafes, airports, trains, and mobile phone hotspots.

### How It Works:
1. **Concurrent AP + STA with Hardware NAPT**:
   - The ESP32-S3 runs in `WIFI_AP_STA` mode.
   - The **AP** broadcasts your private network (SSID: `Planck`, WPA2, configurable password).
   - The **STA** interface connects to the upstream Wi-Fi (hotel, cafe, or phone hotspot).
   - lwIP Network Address and Port Translation (**NAPT**) is enabled between AP and STA (`WiFi.AP.enableNAPT(true)`). All client devices connected to `Planck` share the upstream internet through the ESP32 without requiring router access.
2. **Zero-Configuration Client Filtering**:
   - The AP's DHCP server assigns `192.168.4.1` (the ESP32 itself) as the **only DNS server**.
   - Every phone, tablet, and laptop connected to `Planck` is automatically ad-blocked and tracker-filtered with zero client-side configuration.
3. **DNS Bypass Mitigation**:
   - Standard DHCP clients route all DNS queries directly to the local port 53 resolver.
   - *Technical Note on NAPT Outbound Redirection*: lwIP NAPT performs source translation (SNAT) for outgoing packets. Full destination NAT (DNAT) packet interception (such as Linux `iptables -t nat -A PREROUTING -p udp --dport 53 -j REDIRECT`) is not present in stock lwIP NAPT without custom kernel patches. However, providing `192.168.4.1` as the sole DHCP DNS server forces all standard iOS, Android, macOS, and Windows clients to route through Planck automatically.

### Setup & Switching:
- **Web Dashboard**: Settings → Mode, or tap the mode pill at the top of the Overview. Pick hotel or café Wi-Fi in Settings → Travel networks.
- **Hardware BOOT Button (GPIO 0)**:
  - **Hold for 3 seconds**: Toggles between Home DNS Mode and Pocket Travel Hotspot Mode.
  - **Hold for 10 seconds**: Resets Wi-Fi and the admin password — clears saved upstream networks and the dashboard Home Wi-Fi, restores the default hotspot name and password and the `config.h` admin password, and restarts in Home mode (or Travel mode if `config.h` has no Wi-Fi details). With the web-flasher image the dashboard then runs first-run setup again. Lists and local records are kept.
- **Captive Portal Initial Setup**: If no upstream network is saved or in range, connecting to `Planck` and opening any web page (or clicking the Wi-Fi setup notification) automatically redirects to `http://192.168.4.1` to scan for and join an upstream network.
- **Persistent Network Memory**: Stores up to 5 upstream networks in LittleFS (matched case-sensitively) and scans to join the strongest known network in range (backing off from 15 s to 2 min when none are nearby so the hotspot stays reachable).

### 🏨 Hotel Captive Portals & Login Bypass:
- **Auto-Detection**: Planck automatically probes `http://connectivitycheck.gstatic.com/generate_204`. If an upstream network intercepts HTTP (returning HTTP 200/302 instead of 204), a banner appears on the dashboard: *"This Wi-Fi wants you to sign in"*.
- **Portal Login Mode (5-Minute Temporary Bypass)**:
  - Tap "Pause 5 min to sign in" on the dashboard or type `portal 300` in serial.
  - Temporarily suspends ad-blocking and passes all DNS queries cleanly through to upstream resolvers for 5 minutes.
  - This ensures hotel login scripts, authentication tokens, and redirect domains load reliably without being blocked.
  - Automatically restores active ad-blocking after 5 minutes or on demand.

### 🔋 Battery & Power Management:
- **LiPo Battery Support**: The XIAO ESP32S3 features onboard lithium battery charging pads (`BAT+` and `BAT-` on the underside of the board).
- **Voltage & Capacity Monitoring**: An optional 2x resistor divider (e.g. two 100kΩ resistors) connected to ADC Pin **GPIO 1 (A0)** measures battery voltage (3.2V to 4.2V) and displays real-time battery percentage (`🔋 85%`) on the web dashboard.
- **Low-Power Mode**: Toggle "Low Power Mode" via the dashboard or serial (`power on`):
  - Reduces CPU clock from 240 MHz down to **160 MHz** (cutting active core power consumption by ~40%).
  - Reduces Wi-Fi TX power from 19.5 dBm to **11 dBm** (and skips 6 s DoT keepalives) to maximize battery run time while traveling.

### 📡 Radio Sharing & Realistic Throughput Expectations:
> [!NOTE]
> The ESP32-S3 has a **single 2.4 GHz Wi-Fi radio**. In AP+STA mode:
> - The AP and STA must operate on the **same Wi-Fi channel** as the upstream network.
> - The radio time-slices between receiving packets from connected clients and transmitting them to the upstream access point.
> - **Throughput is low.** In our tests most sites downloaded at only about **0.4 Mbit/s** through the hotspot; Cloudflare reached 4–8 Mbit/s. We haven't pinned down why yet. Expect it to be fine for messaging, maps, email and light browsing, and not for video calls, streaming or large downloads.

---

## 🧪 Travel Mode Test Plan

Follow this verification procedure to confirm Travel Mode:

1. **Enable Travel Mode**:
   - In serial monitor, enter `mode travel` (or hold the BOOT button for 3 seconds).
   - Verify the serial log shows `⚛️ Planck Hotspot Active!` with hotspot IP `192.168.4.1`.
2. **Connect Upstream Wi-Fi**:
   - In serial monitor, enter `scan` to list nearby networks.
   - Enter `join <SSID> <Password>` to link to your phone hotspot or home Wi-Fi.
   - Verify: `Upstream connected! IP: ... (Signal: -xx dBm)` and `[NAPT] Hardware NAPT routing enabled`.
3. **Connect Client Device**:
   - On a phone or laptop, join Wi-Fi network `Planck` with password `Planck123`.
   - Verify client receives IP `192.168.4.2` and DNS `192.168.4.1`.
4. **Verify Ad Blocking on Client**:
   - Run `nslookup doubleclick.net 192.168.4.1` on the client (or open `http://192.168.4.1` in mobile browser).
   - Verify `doubleclick.net` returns `0.0.0.0` and the user LED pulses (only when no microSD card is inserted).
5. **Verify Normal Internet Browsing**:
   - Browse to `https://google.com` or `https://github.com` on the client.
   - Verify web pages load seamlessly through the NAPT bridge.
6. **Verify Captive Portal Bypass**:
   - Tap "Pause 5 min to sign in" on the dashboard (or enter `portal 300` in serial).
   - Run `nslookup doubleclick.net 192.168.4.1`. Verify it resolves to upstream IP during the 5-minute login window.
   - Click "Resume Blocking" (or enter `portal off`). Verify `doubleclick.net` is blocked again immediately.

---

## 🌐 Router & Network Configuration

To protect your entire household, configure your home router to hand out the XIAO's IP address as the **primary and ONLY DNS server**:

1. Log in to your home router admin panel (usually `http://192.168.1.1`).
2. Navigate to **DHCP Server Settings** / **LAN Settings**.
3. Locate **Primary DNS Server** and enter the XIAO ESP32S3's static IP (e.g. `192.168.1.53`).
4. **CRITICAL**: Leave **Secondary DNS blank / empty** (or set it to the same IP: `192.168.1.53`).
   > ⚠️ **Warning**: Operating systems (especially Windows, macOS, Android, and iOS) query secondary DNS servers concurrently or round-robin. If you configure `8.8.8.8` or `1.1.1.1` as secondary DNS on your router, devices will bypass ad blocking whenever the secondary server responds faster!
5. Save settings and renew DHCP leases on your devices (or restart your router).

---

## 🧪 Verification & Testing

Verify that blocking and forwarding work as expected using `nslookup`:

### 1. Test Blocked Domain (Ad / Tracker)
```bash
nslookup doubleclick.net 192.168.1.53
```
**Expected Output**:
```text
Server:     192.168.1.53
Address:    192.168.1.53#53

Name:       doubleclick.net
Address:    0.0.0.0
```
*(The onboard LED pulses briefly when a domain is blocked, unless a microSD card is inserted.)*

### 2. Test Allowed / Legitimate Domain
```bash
nslookup google.com 192.168.1.53
```
**Expected Output**:
```text
Server:     192.168.1.53
Address:    192.168.1.53#53

Non-authoritative answer:
Name:   google.com
Address: 142.250.190.46
```

### 3. Test DNS over TCP
```bash
nslookup -vc google.com 192.168.1.53
```

---

## 🖥️ Web Dashboard & REST API

Open your browser and navigate to:
```
http://192.168.1.53   or   http://planck.local
```

<p align="center"><img src="docs/dashboard.png" width="820" alt="Planck dashboard on a phone: overview, activity, devices and settings"></p>

<p align="center"><img src="docs/setup.png" width="820" alt="First-run setup: passwords, home or travel, Wi-Fi, done"></p>

<sub>Screenshots use demo data.</sub>

### Web UI Features:
- **Overview**: Whether Planck is protecting you (or paused, updating, offline), lookups blocked since restart and as a share of all lookups, devices seen, blocklist size. Pause for 5 minutes or an hour, resume, or update the blocklists. A one-line insight ("Your Living room TV tried to reach Samsung trackers 1,655 times in the last 2h") can be shared or copied.
- **Who's tracking you**: Blocked lookups from the rolling log grouped by company, using a table of ~50 ad and tracking companies built into the page; other domains are grouped by site.
- **Activity**: The live lookup feed with filters and search. Tap one to always allow or always block it.
- **Devices**: Per-device lookups and block rate since restart, and the companies each one tried to reach lately. Tap a name to rename it (names are stored on Planck; the DHCP server doesn't keep hostnames). In Home mode, if your router forwards everyone's lookups, they all show up as the router.
- **Settings**: Mode, Home Wi-Fi (with a nearby-network picker and optional static IP), travel networks (scan, join, forget), blocklists, Always allow / Always block lists, subdomain blocking, admin password, hotspot name and password, local DNS names, upstream DNS, low power, LED, backup & restore, OTA firmware updates, and system stats.
- **First-run setup**: While the admin password is still the public default `admin123`, the dashboard opens a three-step setup that replaces it. A password compiled into `config.h` never triggers it.

### REST API:
You can integrate Planck with Home Assistant, Prometheus, or custom scripts:

#### `GET /api/stats`
Unauthenticated summary endpoint returning telemetry (`version`, `setup_required`, `authenticated`, encrypted DNS status, battery, memory/reset telemetry, and cache metrics). Sensitive fields (`top_blocked`, `top_queried`, and `saved_networks`) are included only when authenticated via `X-Session-Token` or `X-Admin-Password`:
```json
{
  "version": "1.5.1",
  "setup_required": false,
  "authenticated": false,
  "operating_mode": "home",
  "upstream_connected": true,
  "hostname": "planck",
  "your_ip": "192.168.1.42",
  "ap_clients": 0,
  "travel_ap_ssid": "Planck",
  "upstream_ssid": "MyHomeWiFi",
  "upstream_rssi": -54,
  "upstream_ip": "192.168.1.53",
  "captive_portal_detected": false,
  "encrypted_dns": {
    "enabled": true,
    "available": true,
    "connected": true,
    "active": true,
    "server": "cloudflare-dns.com",
    "tls_queries": 2800,
    "plain_fallbacks": 12,
    "connect_failures": 0,
    "paused": false,
    "plain_for_sec": 0
  },
  "portal_login_active": false,
  "portal_remaining_sec": 0,
  "battery_voltage": 0.0,
  "battery_percent": 0,
  "is_battery": false,
  "low_power_mode": false,
  "uptime_sec": 3600,
  "total_queries": 4210,
  "blocked_queries": 1052,
  "blocked_percent": 24.98,
  "forwarded_queries": 2840,
  "cache_hits": 318,
  "cache_hit_percent": 7.55,
  "local_dns_queries": 14,
  "blocklist_count": 308732,
  "blocklist_last_updated": 1730700000,
  "blocklist_download_ok": true,
  "blocklist_cache_save_ok": true,
  "is_updating": false,
  "blocking_paused": false,
  "pause_remaining_sec": 0,
  "cache_entries": 184,
  "cache_capacity": 512,
  "cache_evictions": 0,
  "free_heap": 112640,
  "min_free_heap": 98304,
  "free_psram": 5200000,
  "total_psram": 8388608,
  "reset_reason": "poweron",
  "coredump_present": false,
  "loop_stack_hwm": 6144,
  "saved_networks_count": 0
}
```

#### `GET /api/devices`
Requires `X-Session-Token` or `X-Admin-Password`. Per-device counters since restart (up to 32 devices), plus the most-blocked domains in the rolling log overall and per device:
```json
{
  "uptime_sec": 8040,
  "log_entries": 2000,
  "log_window_sec": 8040,
  "blocked": [{"domain": "samsungads.com", "count": 1655}],
  "devices": [{"ip": "192.168.4.31", "name": "Living room TV", "total": 2210, "blocked": 1756,
               "last_seen_ago": 3, "top_blocked": [{"domain": "samsungads.com", "count": 1655}]}]
}
```

#### Protected Endpoints & Actions (`POST /api/action`)
`GET /api/queries` (supports `limit`, `offset`, `status`, `q`, `client` filters and returns `X-Total-Count`), `GET /api/devices`, `GET /api/custom_dns`, `GET`/`POST /api/lists`, `POST /api/action`, `POST /api/custom_dns`, `GET /api/backup`, `POST /api/restore`, `POST /api/ota`, post-setup `GET /api/wifi/scan`, and post-setup `POST /api/setup` require authentication via either `X-Session-Token` (obtained from `POST /api/auth/login`) or `X-Admin-Password` (first-run `POST /api/setup` and `GET /api/wifi/scan` are open only while the admin password is still the default `admin123`). All JSON `POST` endpoints require `Content-Type: application/json`, and Home-mode requests must present an allowed `Host` (and matching `Origin` when sent). Repeated wrong passwords are throttled (1 s per failure, 60 s after 5 in a row).
```bash
# Pause blocking for 5 minutes
curl -X POST http://planck.local/api/action -H "X-Admin-Password: admin123" \
     -H "Content-Type: application/json" -d '{"action": "pause", "duration": 300}'

# Reload blocklists
curl -X POST http://planck.local/api/action -H "X-Admin-Password: admin123" \
     -H "Content-Type: application/json" -d '{"action": "reload"}'
```

---

## ⚖️ Known Limits & Design Trade-offs

1. **No YouTube or in-app ads**:
   Planck only sees the name of the server a device is about to contact, never what's inside the (encrypted) connection. YouTube serves ads from the same servers as the videos (`*.googlevideo.com`) and announces them in the same `youtube.com` responses, so blocking them would break playback. The same goes for Instagram/Facebook sponsored posts, Twitch and most Spotify ads. Use an in-browser blocker such as uBlock Origin (Firefox) or an alternative client (e.g. SmartTube on Android TV) for those; Planck covers everything else on the network, including devices where you can't install anything.
2. **Devices with their own encrypted DNS skip Planck**:
   Chrome/Firefox "Secure DNS", Android "Private DNS" and Apple iCloud Private Relay send lookups straight to their own servers, so Planck never sees them. Turn those off on devices you want filtered, or block outbound port 853 and known DNS-over-HTTPS servers on your router.
3. **IPv6 requires dual-stack router configuration**:
   Planck answers dual-stack UDP/TCP DNS queries on IPv4 and IPv6 (`::`) in Home mode. If your router automatically hands out its own or your ISP's IPv6 DNS servers (RDNSS / DHCPv6 DNS), disable router IPv6 DNS or point it at Planck's link-local or global IPv6 address (shown under Settings → System & stats). Travel mode intentionally stays IPv4-only because lwIP NAPT only forwards IPv4 traffic.
4. **Encrypted DNS is best effort**:
   Lookups go out encrypted (DNS-over-TLS) whenever the connection is up, and as plain DNS otherwise: for a few seconds after a restart or reconnect, on networks that block port 853, while a hotel sign-in page is open, and with resolvers other than Cloudflare, Quad9, Google and AdGuard DNS. There's no strict "encrypted only" mode yet.
5. **UDP payload limit on oversized answers**:
   Replies over DNS-over-TLS or upstream TCP fallback (when an upstream UDP response sets `TC=1`) up to 4,096 bytes are delivered intact to DNS-over-TCP clients, while UDP clients receive `TC=1` above 1,472 bytes (avoiding IP fragmentation) so standard resolvers automatically retry over TCP/53.
6. **2.4 GHz only, and Travel mode shares one radio**:
   The ESP32-S3 has a single 2.4 GHz radio. In Travel mode it carries both the hotspot and the upstream link, so throughput is low: about 0.4 Mbit/s to most sites in our tests (4–8 Mbit/s to Cloudflare). Good for messaging and light browsing, not for video or big downloads.
7. **Single point of failure**:
   When the board reboots or loses power, DNS stops until it's back on Wi-Fi (blocking resumes immediately from the cached list). For redundancy, run two Planck boards on separate static IPs and set both as DNS servers on your router.

---

## 🙏 Prior Art & Inspiration
Planck is a clean-room implementation built from scratch in C++, standing on the shoulders of earlier open-source network blockers:
- **[Pi-hole](https://github.com/pi-hole/pi-hole)** — popularized network-wide DNS sinkhole ad blocking and the UX expectations around allow/blocklists and query visibility.
- **[ESP32_AdBlocker](https://github.com/s60sc/ESP32_AdBlocker)** — a mature ESP32 DNS ad blocker (including wired Ethernet support) that proved standalone ESP32 network filtering works in practice.
- **[esp32-c3-adblock](https://github.com/M-Abozaid/esp32-c3-adblock)** — showed how sorted compact domain hashes and binary search can fit hundreds of thousands of blocked domains cleanly onto constrained ESP32 microcontrollers.

---

## 📄 License
[MIT](LICENSE). Third-party components and the default blocklist are credited in [NOTICE](NOTICE). Report security issues privately, see [SECURITY.md](SECURITY.md).
