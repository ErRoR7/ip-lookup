# ip-lookup

Bulk IP, domain, URL, hash, and ASN lookup and enrichment for SOC analysts.
Paste indicators to get a dense triage table with geolocation, RDAP, DNS,
certificate transparency, BGP, threat intel, and a 0–100 risk score. All
sources are keyless and browser-direct. There is no backend, no API key setup,
and no build step.

## Features

- Bulk input and drag-and-drop: paste firewall, proxy, or EDR log lines, or
  drop `.log`, `.txt`, or `.csv` files. Indicators extract automatically with
  a live counter. Auto-refang (`hxxp`, `[.]`, `[:]`, `[at]`) is on by default
  and can be toggled off.
- Indicator types: IPv4, small IPv4 CIDRs (`/24`–`/32`),
  IPv6 with special-use classification, domains and hostnames, URLs, file
  hashes (MD5, SHA-1, SHA-256), and ASNs (`AS15169`).
- SIEM pivot URLs: link from Splunk, Sentinel, Kibana, or Wazuh via
  `#q=8.8.8.8,example.com`. The URL hash keeps indicators out of server logs.
- Per-run source toggles: collapsible source drawer with Fast, Full, and
  Passive only presets, saved in `localStorage`.
- Parallel enrichment: sources run concurrently per indicator with a 12s
  timeout per source. Up to 6 indicators run in flight with incremental
  rendering and a Stop button.
- Risk score (0–100) with audit breakdown: color-coded Risk column with a
  hover tooltip and an expanded breakdown for every point. See weights below.
- Heuristic tag pills: VPN, TOR EXIT, Newly Registered Domains (NRD `<30d` or
  `<90d`), residential-proxy vendor, open proxy ports, residential rDNS,
  HOSTING/DC, MOBILE, CVE counts, DNSBL listings, and SPF status in DNS.
- CISA KEV cross-check: Shodan-reported CVEs match against the CISA Known
  Exploited Vulnerabilities catalog and show in red.
- Outbound pivots: one-click links to VirusTotal, MalwareBazaar, Triage
  (hashes), AbuseIPDB, GreyNoise, OTX, Shodan, Censys, RIPEstat, HE BGP,
  PeeringDB, urlscan, and crt.sh, plus a collapsible reference directory.
- Filter-aware export: CSV (UTF-8 BOM, formula-injection safe, including VPN,
  Tor, tags, domain age, and score reasons), JSON, Copy Markdown table, and
  Copy defanged. All rendering is XSS-safe.
- Local state: 24h `localStorage` cache with a Cache counter, Clear cache, and
  Bypass cache toggle. Stores the last 15 lookup batches, saved preferences,
  and light/dark themes. Zero JS dependencies or build step.
- Extras: interactive stat-card quick filters, sortable and filterable table
  with lazy expandable detail rows, collapsible activity log with error badge,
  Help modal, Windows tools modal, and Ctrl+Enter to run.

## Enrichment sources (all keyless)

| Source | Provides |
|---|---|
| ipwho.is → ipapi.co (fallback) | Geolocation |
| rdap.org | IP and domain RDAP (registrar, creation/expiry, NRD age) |
| Cloudflare / Google DoH | DNS records, SPF check, reverse DNS |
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
| Newly registered domain (`< 30 days`) | +20 |
| Shodan vulns | +5 each (max 15) |
| Likely VPN | +10 |
| Residential rDNS | +10 |
| New domain (`30–89 days`) | +10 |
| 10+ urlscan hits | +5 |

Capped at 100.

## Usage

Open `index.html` in any modern browser. Some sources are stricter about
`file://` origins, so serving it locally works best:

```bash
python3 -m http.server 8000
# then open http://localhost:8000
```

Paste indicators into the textarea, toggle sources as needed, and select
**Enrich** (or Ctrl+Enter).

## Privacy

Lookups go directly from your browser to the source APIs above. There is no
server component, no analytics, and nothing to configure. Treat pasted
indicators as leaving your machine because they are sent to those public
sources.

## Notes / limitations

- Free-tier quotas apply. hackertarget passive DNS allows ~100 lookups/day
  and degrades gracefully when exhausted.
- crt.sh is intermittently flaky (502/429s). The app retries once, then falls
  back to Cert Spotter automatically.
- bgpview.io went offline (NXDOMAIN) in mid-2026. BGP and ASN enrichment now
  use RIPEstat.
- Tor exit-list failures degrade to a single log line instead of per-row
  errors.

## Changelog

- **v2.4 (Nov 15, 2026)**: fixes from the Gemini code review.
  - Progress bar counts finished indicators instead of over-counting per source.
  - Hung fetches abort on timeout and on Stop (AbortController).
  - Hash and urlscan detail links render as links instead of escaped text.
  - IPv6 validation allows IPv4 only in the last group and adds IPv4-mapped,
    documentation, and multicast classification.
  - DoH skips re-querying Google on empty answers and records partial failures.
  - Shodan 404 returns empty instead of failing.
  - Added one 429 retry (Retry-After) for ipapi.co and urlscan.
  - localStorage prunes expired entries and retries after quota errors.
  - Domains inside URL paths are no longer double-counted.
  - Risk score keys off raw signals rather than tag text.
  - Fixed table colspan and type filter.
- **Oct 12, 2026**: crt.sh retries once after 1s, then falls back to Cert Spotter.
- **v2.3**: CISA KEV cross-check, 0–100 risk score, hash indicators
  (MD5/SHA-1/SHA-256) with VT/MalwareBazaar/Triage pivots, ASN input via
  RIPEstat.
- **v2.2**: parallel enrichment, 12s source timeout, IPLogs VPN/proxy check,
  Tor exit check, heuristic tag pills, and "flagged" stat.
- **v2.1**: Shodan InternetDB, urlscan.io, passive DNS, DNSBL via DoH, and
  domain RDAP.
- **v2.0**: SOC-toolkit redesign with bulk input, auto-refang, indicator
  extraction, toggleable sources, and a dense table UI. Dropped map and card
  views to stay scoped to lookup and enrichment.
- **v1.x**: single-indicator lookup with Leaflet map.
