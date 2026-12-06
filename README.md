# ip-lookup

Bulk IP / domain / URL / hash / ASN lookup and enrichment for SOC analysts.
Paste indicators, get a dense triage table with geolocation, RDAP, DNS,
certificate transparency, BGP, threat intel, and a 0–100 risk score — all from
keyless, browser-direct sources. No backend, no API keys, no build step.

## Features

- **Bulk input** — paste firewall / proxy / EDR log lines; indicators are
  extracted automatically. Auto-refang (`hxxp`, `[.]`, `[at]`) is on by default
  and can be toggled off.
- **Indicator types** — IPv4, IPv6 (with special-use classification), domains /
  hostnames, URLs, file hashes (MD5, SHA-1, SHA-256), and ASNs (`AS15169`).
- **Per-run source toggles** — enable only the enrichments you need.
- **Parallel enrichment** — sources run concurrently per indicator (12s
  per-source timeout), up to 6 indicators in flight; Stop button included.
- **Risk score (0–100)** — color-coded Risk column plus a "high risk" stat card
  (score ≥ 50). Weights below.
- **Heuristic tag pills** — VPN, TOR EXIT, residential-proxy vendor, open proxy
  ports, residential rDNS, HOSTING/DC, MOBILE, CVE counts, DNSBL listings.
- **CISA KEV cross-check** — Shodan-reported CVEs matched against the CISA
  Known Exploited Vulnerabilities catalog, flagged red.
- **Outbound pivots** — one-click links to VirusTotal, MalwareBazaar, Triage
  (hashes), AbuseIPDB, GreyNoise, OTX, Shodan, Censys, RIPEstat, HE BGP,
  PeeringDB, urlscan, and crt.sh (plus footer links to Talos and other tools).
- **Export** — CSV (formula-injection safe, including VPN/Tor/tags) and JSON;
  all rendering is XSS-safe.
- **Local state** — 24h `localStorage` cache, light/dark themes. Zero JS
  dependencies or build step.
- **Extras** — Windows tools modal, Ctrl+Enter to run, activity log, live
  progress bar, sortable and filterable results table with expandable detail rows.

## Enrichment sources (all keyless)

| Source | Provides |
|---|---|
| ipwho.is → ipapi.co (fallback) | Geolocation |
| rdap.org | IP and domain RDAP (registrar, creation/expiry) |
| Cloudflare / Google DoH | DNS records, reverse DNS |
| crt.sh → Cert Spotter (fallback) | Certificate transparency (crt.sh retried once after 1s) |
| RIPEstat | BGP network info, announced prefixes, ASN overview |
| Shodan InternetDB | Open ports, CVEs, tags |
| urlscan.io | Scan prevalence |
| hackertarget | Passive DNS (reverse IP / host search, ~100/day free) |
| Spamhaus ZEN, SpamCop, Barracuda via DoH | DNSBL listings (`127.255.255.x` = operator error, never a listing) |
| IPLogs | VPN/proxy detection, names the VPN operator |
| Tor Project bulk exit list | Tor exit-node check (cached) |
| CISA | KEV catalog cross-check |

## Risk score weights

| Signal | Points |
|---|---|
| KEV-listed CVE on the host | +40 |
| Tor exit node | +30 |
| Named VPN provider | +25 |
| DNSBL listed | +25 |
| Residential-proxy tag | +25 |
| VPN detected (unnamed) | +20 |
| Open proxy ports | +20 |
| Shodan vulns | +5 each (max 15) |
| Likely VPN | +10 |
| Residential rDNS | +10 |
| 10+ urlscan hits | +5 |

Capped at 100.

## Usage

Open `index.html` in any modern browser — that's it. For the cleanest
experience (some sources are stricter about `file://` origins), serve it
locally:

```bash
python3 -m http.server 8000
# then open http://localhost:8000
```

Paste indicators into the textarea, toggle sources as needed, hit **Enrich**
(or Ctrl+Enter).

## Privacy

Every lookup goes directly from your browser to the source APIs. There is no
server component, no analytics, and nothing to configure — but treat pasted
indicators as leaving your machine (they go to the public sources above).

## Notes / limitations

- Free-tier quotas apply: hackertarget passive DNS is ~100 lookups/day and
  degrades gracefully when exhausted.
- crt.sh is intermittently flaky (502/429s); the app retries once, then falls
  back to Cert Spotter automatically.
- bgpview.io went offline (NXDOMAIN) in mid-2026; BGP/ASN enrichment now uses
  RIPEstat.
- Tor exit-list failures degrade to a single log line instead of per-row
  errors.

## Changelog

- **v2.4 (Nov 15, 2026)** — Fixes from the Gemini code review: progress bar
  counts finished indicators (was over-counting per source); hung fetches
  now abort on timeout and on Stop (AbortController); hash/urlscan detail
  links render as links instead of escaped text; IPv6 validation only
  allows IPv4 in the last group, plus IPv4-mapped/documentation/multicast
  classification; DoH no longer re-queries Google on empty answers and
  records partial failures; Shodan 404 returns empty instead of failing;
  one 429 retry (Retry-After) for ipapi.co/urlscan; localStorage prunes
  expired entries and retries after quota errors; domains inside URL
  paths are no longer double-counted; risk score keys off raw signals,
  not tag text; table colspan and type filter fixed.
- **Oct 12, 2026** — crt.sh retries once after 1s, then Cert Spotter fallback.
- **v2.3** — CISA KEV cross-check, 0–100 risk score, hash indicators
  (MD5/SHA-1/SHA-256) with VT/MalwareBazaar/Triage pivots, ASN input via
  RIPEstat.
- **v2.2** — Parallel enrichment, 12s source timeout, IPLogs VPN/proxy check,
  Tor exit check, heuristic tag pills, "flagged" stat.
- **v2.1** — Shodan InternetDB, urlscan.io, passive DNS, DNSBL via DoH, domain
  RDAP.
- **v2.0** — SOC-toolkit redesign: bulk input, auto-refang, indicator
  extraction, toggleable sources, dense table UI. Dropped the map/card views
  to stay scoped to lookup + enrichment.
- **v1.x** — Single-indicator lookup with Leaflet map.
