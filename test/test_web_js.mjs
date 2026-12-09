import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const html = fs.readFileSync(path.join(ROOT, "web", "index.html"), "utf8");
const webDashboardCpp = fs.readFileSync(path.join(ROOT, "src", "web_dashboard.cpp"), "utf8");

// 1. Verify single inline <script> and extract JS source
const scriptMatches = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)];
assert.equal(scriptMatches.length, 1, `Expected 1 inline <script> in web/index.html, found ${scriptMatches.length}`);
const scriptSrc = scriptMatches[0][1];

// Compile first so syntax errors give clear locations
new vm.Script(scriptSrc, { filename: "web/index.html:<script>" });

// 2. Execute script in a minimal DOM/browser sandbox to test pure JS helpers directly
function makeMockElement() {
  const classes = new Set(["hidden"]);
  const attrs = new Map();
  return {
    value: "",
    textContent: "",
    innerHTML: "",
    disabled: false,
    checked: false,
    dataset: {},
    style: {},
    options: [],
    classList: {
      add: (...c) => c.forEach(x => classes.add(x)),
      remove: (...c) => c.forEach(x => classes.delete(x)),
      toggle: (c, force) => (force === undefined ? (classes.has(c) ? classes.delete(c) : classes.add(c)) : (force ? classes.add(c) : classes.delete(c))),
      contains: c => classes.has(c),
    },
    setAttribute: (k, v) => attrs.set(k, String(v)),
    removeAttribute: k => attrs.delete(k),
    getAttribute: k => attrs.get(k) ?? null,
    addEventListener: () => {},
    querySelectorAll: () => [],
    closest: () => null,
    focus: () => {},
    appendChild: () => {},
  };
}

const elCache = new Map();
const storageMap = new Map();
const sandbox = {
  console,
  Math,
  Number,
  String,
  Boolean,
  Array,
  Object,
  Map,
  Set,
  Date,
  RegExp,
  Promise,
  Error,
  URLSearchParams,
  encodeURIComponent,
  decodeURIComponent,
  navigator: { clipboard: { writeText: async () => {} } },
  location: { search: "", reload: () => {} },
  history: { replaceState: () => {} },
  matchMedia: () => ({ matches: false }),
  sessionStorage: {
    getItem: k => storageMap.get(k) ?? null,
    setItem: (k, v) => storageMap.set(k, String(v)),
    removeItem: k => storageMap.delete(k),
  },
  document: {
    hidden: true,
    activeElement: null,
    documentElement: makeMockElement(),
    body: makeMockElement(),
    getElementById: id => {
      if (!elCache.has(id)) elCache.set(id, makeMockElement());
      return elCache.get(id);
    },
    createElement: () => makeMockElement(),
    querySelectorAll: () => [],
    addEventListener: () => {},
  },
  setInterval: () => 0,
  clearInterval: () => {},
  setTimeout: () => 0,
  clearTimeout: () => {},
  requestAnimationFrame: fn => fn(0),
  fetch: async () => ({
    ok: false,
    status: 503,
    headers: { get: () => null },
    json: async () => ({}),
    text: async () => "",
  }),
};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;

const ctx = vm.createContext(sandbox);
const instrumented = `${scriptSrc}\n;globalThis.__planckExports = { esc, dur, fmt, compact, mmss, companyOf, companyTotals, companyRows, dnsPrivacy, S };`;
vm.runInContext(instrumented, ctx, { filename: "web/index.html:<script>" });

const { esc, dur, fmt, compact, mmss, companyOf, companyTotals, companyRows, dnsPrivacy, S } = ctx.__planckExports;

// 3. Test formatting & escaping helpers
assert.equal(esc(`<img src="x" onerror='y'>&`), "&lt;img src=&quot;x&quot; onerror=&#39;y&#39;&gt;&amp;");
assert.equal(esc(null), "");
assert.equal(esc(undefined), "");
assert.equal(esc(42), "42");

assert.equal(fmt(0), "0");
assert.equal(fmt(12345), "12,345");
assert.equal(compact(0), "0");
assert.equal(compact(9999), "9,999");
assert.equal(compact(10000), "10k");
assert.equal(compact(1500000), "1.5M");

assert.equal(dur(0), "0s");
assert.equal(dur(59), "59s");
assert.equal(dur(60), "1 min");
assert.equal(dur(3661), "1h 1m");
assert.equal(dur(90061), "1d 1h");
assert.equal(mmss(65), "1:05");

// 4. Test tracker grouping, escaping, and empty state
assert.equal(companyOf("pagead2.googlesyndication.com").name, "Google");
assert.equal(companyOf("metrics.custom.co.uk").name, "custom.co.uk");
assert.equal(companyOf("pixel.example.org").name, "example.org");

S.devices = {
  blocked: [
    { domain: "doubleclick.net", count: 12 },
    { domain: "google-analytics.com", count: 8 },
    { domain: "<script>alert(1)</script>.tracker.org", count: 3 },
  ],
  devices: [],
};
const totals = companyTotals();
assert.equal(totals[0].name, "Google");
assert.equal(totals[0].n, 20);
assert.equal(totals[0].sites.size, 2);

const rowsHtml = companyRows(totals, 6);
assert.match(rowsHtml, /Google/);
assert.match(rowsHtml, /2 domains/);
assert.ok(!rowsHtml.includes("<script>alert(1)</script>"), "companyRows must escape domains");
assert.equal(companyRows([], 6), `<div class="empty">Nothing blocked yet.</div>`);

// 5. Test dnsPrivacy states
assert.equal(dnsPrivacy(null).short, "");
assert.equal(dnsPrivacy(null).long, "");
assert.equal(dnsPrivacy({ encrypted_dns: { enabled: false } }).short, "Plain");
assert.equal(dnsPrivacy({ encrypted_dns: { enabled: true, available: false } }).short, "Plain");
assert.equal(dnsPrivacy({ encrypted_dns: { enabled: true, available: true, paused: true } }).short, "Plain for now");
assert.equal(dnsPrivacy({ encrypted_dns: { enabled: true, available: true, active: true, server: "Cloudflare" } }).short, "Encrypted");
assert.match(dnsPrivacy({ encrypted_dns: { enabled: true, available: true, active: false }, captive_portal_detected: true }).long, /sign-in page/);
assert.match(dnsPrivacy({ encrypted_dns: { enabled: true, available: true, active: false, server: "Quad9" } }).long, /port 853/);

// 6. Verify REST API route & JSON field parity between web/index.html and src/web_dashboard.cpp
const jsRoutes = new Set(
  [...scriptSrc.matchAll(/["'`](\/api\/[a-z_\/]+)/g)].map(m => m[1])
);
assert.ok(jsRoutes.size >= 10, `Expected >=10 /api routes in web/index.html, got ${jsRoutes.size}`);
for (const route of jsRoutes) {
  assert.ok(webDashboardCpp.includes(`"${route}"`), `Route ${route} used in web/index.html missing from src/web_dashboard.cpp`);
}

const requiredBackendFields = [
  "version",
  "setup_required",
  "authenticated",
  "operating_mode",
  "upstream_connected",
  "ipv6_local",
  "ipv6_global",
  "blocklist_count",
  "blocklist_last_updated",
  "blocklist_download_ok",
  "blocklist_cache_save_ok",
  "cache_entries",
  "cache_capacity",
  "cache_evictions",
  "is_updating",
  "blocking_paused",
  "pause_remaining_sec",
  "encrypted_dns",
  "portal_login_active",
  "portal_remaining_sec",
  "free_heap",
  "min_free_heap",
  "loop_stack_hwm",
  "reset_reason",
  "coredump_present",
  "top_blocked",
  "top_queried",
  "travel_ap_password_set",
  "home_password_set",
  "log_entries",
  "log_window_sec",
];
for (const field of requiredBackendFields) {
  assert.ok(webDashboardCpp.includes(`"${field}"`), `Expected field "${field}" in src/web_dashboard.cpp`);
}

console.log(`[test_web_js] All JS helper, tracker, DNS privacy, and API parity checks passed (${jsRoutes.size} routes, ${requiredBackendFields.length} API fields).`);
