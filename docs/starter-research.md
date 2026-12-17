# DShield Top Attackers Scraper starter: research and verification notes

Checked on 2026-12-17 against the live Apify API, the live Actor build, the Actor source, the public SANS ISC DShield API and docs, and a live Actor run.

## Product facts

- Actor: `benthepythondev/dshield-top-attackers-scraper` (id `dc4wvI874HRzst2DQ`), page https://apify.com/benthepythondev/dshield-top-attackers-scraper
- Live title: "DShield Top Attackers Scraper - Threat Intelligence"
- Actor stats from the live API on 2026-12-17: 130 total runs, 2 total users, 1 user in the last 7, 30 and 90 days, 29 of 29 public runs succeeded in the last 30 days, 0 ratings, 0 bookmarks
- Created 2026-07-18T21:22:27.720Z, last modified 2026-09-13T12:18:37.966Z; latest build is `1.0.2` (`ai6UGL0WAIE52WBhA`), finished 2026-09-13T12:17:41.116Z, SUCCEEDED
- Live default run options on the Actor: build `latest`, timeout 300 seconds, memory 512 MB
- Input schema: `maxResults` (integer 1 to 1000, default 3, prefill 3). `required` is empty.
- Output: one row per attacker with `ip`, `attacks`, `report_count`, `first_seen`, `last_seen`, `ip_report_url`, `source` and `scraped_at`. The dataset overview schema lists seven of those fields and omits `ip_report_url`, which the live run rows include.
- Live sample run used for example rows: run `6ftcxEP1FhcXVQ8eq`, dataset `AXi9AfFEcfoz5o4fv`, started 2026-12-17T04:26:18.763Z, finished 2026-12-17T04:26:22.069Z, build `1.0.2` (`ai6UGL0WAIE52WBhA`), SUCCEEDED, 3 rows for `{"maxResults":3}`
- Store markdown twin on 2026-12-17 reports "from $2.40 / 1,000 results" and 100.0% runs succeeded
- Store search for `dshield` on 2026-12-17 returned only this Actor

### Live pricing (pay per event, per plan)

| Event | Free | Bronze | Silver | Gold | Platinum | Diamond |
| --- | --- | --- | --- | --- | --- | --- |
| `apify-actor-start` | $0.00005 | $0.000045 | $0.0000425 | $0.00004 | $0.0000375 | $0.000035 |
| `apify-default-dataset-item` | $0.003 | $0.0027 | $0.00255 | $0.0024 | $0.00225 | $0.0021 |

The Free plan price is $3.00 per 1,000 results. The Store page offer "from $2.40 / 1,000 results" is the Gold plan rate; the Diamond plan rate is $2.10 per 1,000 results. The start event is charged once per GB of memory, minimum one event.

## Source behavior verified from dshield-top-attackers-scraper/apify-actor/src/main.py

- Reads `maxResults` and clamps it to 1 to 1000 (default 3). The input schema accepts no other fields.
- Sends `GET https://isc.sans.edu/api/sources/attacks/100?json=1` with a 90 second timeout, a descriptive `User-Agent` (`benthepythondev Apify Actor/1.0 (+https://apify.com/benthepythondev)`) and redirects enabled. It retries up to 4 attempts with linear backoff for connection errors, timeouts and HTTP 408, 425, 429, 500, 502, 503 and 504 responses.
- If direct access still fails, the deployed source has `proxy_country: 'US'` and retries once through an Apify RESIDENTIAL proxy.
- Maps `ip`, `attacks`, `count` to `report_count`, `firstseen` to `first_seen` and `lastseen` to `last_seen`; builds `ip_report_url` as `https://isc.sans.edu/ipinfo/{ip}`; adds `source` (`SANS Internet Storm Center`) and `scraped_at` (UTC ISO timestamp).
- Slices rows to `maxResults` and pushes each row to the default dataset. A missing response or zero rows raises `RuntimeError` and fails the run.
- Uses no SANS account, API key, JavaScript execution, pagination, date filter, scoring or cross-run state.
- The deployed `src/main.py` was ahead of this branch by the `proxy_country: 'US'` fallback and formatting. `scripts/ops/live_source.py --sync dshield-top-attackers-scraper` copied the deployed file into the package before this change, so pushing a build does not roll back the proxy fallback.

## Observed fields on the live sample run

- All three rows carried `source: "SANS Internet Storm Center"`, `ip_report_url` values built from the address, `scraped_at` timestamps on 2026-12-17 and `last_seen: "2026-12-17"`.
- Row 1: ip `91.191.209.198`, attacks `8153`, report_count `157503`, first_seen `2022-06-13`, last_seen `2026-12-17`.
- Row 2: ip `74.50.61.103`, attacks `5888`, report_count `126939`, first_seen `2021-11-19`, last_seen `2026-12-17`.
- Row 3: ip `66.240.205.34`, attacks `4671`, report_count `52502`, first_seen `2021-09-11`, last_seen `2026-12-17`.
- Derived values on the sample run: `observed_days` 1648, 1854 and 1923; `days_since_last_seen` 0 for all three; `attacks_rank` 1, 2 and 3; totals 18,712 attacks, 336,944 reports, average 6237.33, max 8153, min 4671, longest span 1923 days.
- The upstream top-100 list changes over time. Preserve the run ID and observation time with every export, and do not treat the sample as a fixed catalog.

## Live upstream probes (2026-12-17)

- `https://isc.sans.edu/api/sources/attacks/100?json=1` answered HTTP 200 with 100 JSON rows using keys `ip`, `attacks`, `count`, `firstseen` and `lastseen`. The top row matched the Actor output.
- `https://isc.sans.edu/api/` answered HTTP 200 and documents the DShield API. Its "Proper Use of the API" section says the API is provided as-is on a best-effort basis, has no strict rate limits but can return 429 during load, does not currently require authentication, and asks callers to send contact information in a custom User-Agent.
- The same API page says "Do not resell the data." and "It is ok to use this data for commercial purposes, for example to protect your own company's network." It also says "DO NOT USE AS A BLOCKLIST. This data summarizes unfiltered reports and may include false positives."
- `https://isc.sans.edu/robots.txt` answered HTTP 200 with `User-agent: *` and disallow rules for `/admin`, `/portascii.html`, `/date.html`, `/api`, `/ipdetails.html`, `/login`, `/httpheaders` and `/country/countryreport.html`, plus full disallows for several crawler bots. The starter documents that it relies on the documented public API rather than crawling site pages.
- `https://isc.sans.edu/ipinfo/91.191.209.198` answered HTTP 200 with the IP Info page. `https://www.dshield.org/` answered HTTP 200. `https://isc.sans.edu/terms.html` answered HTTP 404.
- `https://apify.com/benthepythondev/dshield-top-attackers-scraper`, its `.md` twin and `/api/openapi` endpoint answered HTTP 200; `https://apify.com/benthepythondev` answered HTTP 200.

## Adjacent and competing Store listings (Apify Store API and markdown twins, 2026-12-17)

The Store search for `dshield` returned only our Actor. Searches for `threat intelligence`, `ioc`, `blacklist` and `ransomware` returned adjacent security-intelligence listings. Direct DShield or SANS ISC listings were not present in the checked top results.

| Actor | Users (30d) | Rating | Price | Notes |
| --- | --- | --- | --- | --- |
| https://apify.com/lofomachines/ransomware-dark-web-data-breach-monitor | 9 | 5.0 from 2 ratings | from $3.00 / 1,000 results | 184 total users, 69.6% runs succeeded; ransomware and breach monitor |
| https://apify.com/epctex/darkweb-scraper | 21 | 5.0 from 7 ratings | from $2.80 / 1,000 results | 1,970 total users, 100% runs succeeded, 64 bookmarks |
| https://apify.com/crawland/ioc-lookup | 1 | No ratings | from $2.00 / 1,000 ioc lookups | 28 total users, 100% runs succeeded; per-indicator lookup with vendor verdicts |
| https://apify.com/obicodes/blacklist-reputation | 2 | No ratings | from $5.00 / 1,000 results | 38 total users, 100% runs succeeded; DNSBL and RBL lookup |
| https://apify.com/benthepythondev/cisa-kev-scraper (our adjacent Actor) | 0 | No ratings | Free $2.50 / 1,000 results | 148 total runs |
| https://apify.com/benthepythondev/epss-cve-scraper (our adjacent Actor) | 2 | No ratings | Free $2.50 / 1,000 results | 146 total runs |
| https://apify.com/benthepythondev/dshield-top-attackers-scraper (this Actor) | 1 | No ratings | from $2.40 / 1,000 results | 130 total runs, 2 total users, 29 of 29 public runs succeeded in the last 30 days |

The adjacent category shows small but real usage for security feeds, with the most-used compared listing at 21 monthly users and the strongest ratings volume at 7 ratings. Our Actor already has 100% recent run success and a lower Store starting price than all four adjacent listings above. The starter's difference is a runnable Python and Node.js CLI with a `--dry-run` preview, a computed worst-case charge cap that respects the 100-row upstream ceiling, IP and date derived fields, deterministic attack rank and run totals, and preservation of every Actor field.

## Voice of the customer and market context

- No written reviews or ratings exist on our DShield Actor at check time. `https://apify.com/api/actor-text-reviews?actorId=dc4wvI874HRzst2DQ` returned `{"json":{"textReviews":[]}}` on 2026-12-17.
- Adjacent listing review verified through the public Apify actor-text-reviews response on 2026-12-17: "Wasn’t sure what to expect but damn! Sure did give me exactly what I needed !" by encouraged_star, 5 stars, 2025-12-21, on the Ransomware & Dark Web Data Breach Monitor reviews page https://apify.com/lofomachines/ransomware-dark-web-data-breach-monitor/reviews. The compared ioc-lookup, darkweb-scraper, blacklist-reputation, epss-cve-scraper and cisa-kev-scraper listings returned empty textReviews arrays.
- Apify buyer preferences recorded in the engine playbook: buyers value clean data, per-run spending caps and easy API or n8n use, and dislike costs that climb at scale and runs without a cost estimate (https://www.trustpilot.com/review/apify.com?page=3). Exact category revenue and conversion rates are not public, so this research makes no revenue claim.
- The Actor's own cost is clear before the first run through `--dry-run`, and the starter caps the worst case at the real 100-row upstream ceiling instead of the schema's 1000-row maximum.

## Data rights and attribution

- The Actor requests the documented public SANS ISC DShield JSON API without signing in, bypassing access controls or using a SANS key. It does not copy competitor code, branding or listing text.
- The DShield API page asks callers to send a custom User-Agent with contact information and says not to resell the data and not to use the output as a blocklist. The Actor sends a descriptive User-Agent with the builder URL. The starter tells users to review current SANS ISC terms, preserve source attribution and observation provenance, and treat rows as observations rather than a deny list.
- `isc.sans.edu/robots.txt` disallows `/api` for general crawlers, so the starter does not crawl SANS pages and documents that the Actor uses the public API.
- Every row preserves `source`, `ip_report_url` and `scraped_at`. The starter links only to Apify pages, Apify API documentation and SANS ISC pages.
- The Actor package metadata paths in `.actor/actor.json` were changed from `./Dockerfile` and `./README.md` to `../Dockerfile` and `../README.md` so apify-cli accepts the package layout. No Actor source behavior, Store title, description, README or pricing was changed by this starter job.

## Why a starter for this Actor

- No public starter repository existed for this Actor: `gh api repos/benthepythondev00/starter-dshield-top-attackers-scraper` returned 404 on 2026-12-17, and no dshield starter directory existed under `_marketing/ecosystem/`.
- The Actor had 1 monthly user and 2 total users while 29 of 29 public runs succeeded in the last 30 days. The gap is discovery and a clear first run rather than reliability.
- The default input returns 3 attacker rows from the upstream top 100, and the list changes over time. The starter makes the 100-row ceiling explicit, shows a dry-run cost cap before spending, adds IP version and observation-span fields, and records run provenance.
- The Actor README documents 7 dataset fields, while live rows also include `ip_report_url`. The starter documents both the schema view and the live row shape so joins and CSV exports do not lose the IP report link.

## What the starter adds beyond the raw Actor

| Field | Rule |
| --- | --- |
| `ip_version` | `ipv4` or `ipv6` when `ip` parses as an IP address, else null |
| `observed_days` | Whole days between `first_seen` and `last_seen` when both parse and the range is non-negative, else null |
| `days_since_last_seen` | Whole days between `last_seen` and the UTC date of `scraped_at`, clamped to 0, or null when either date is unusable |
| `attacks_rank` | One-based rank by `attacks` descending, ties kept in input order; rows without numeric `attacks` get null |
| `has_ip_report_url` | True when `ip_report_url` is a non-empty string |
| `records_returned` | Number of attacker rows in the run |
| `unique_ips` | Distinct non-empty `ip` values in the run |
| `total_attacks` | Sum of numeric `attacks` values in the run |
| `total_report_count` | Sum of numeric `report_count` values in the run |
| `average_attacks` | Mean of numeric `attacks` values rounded to 2 decimals, or null for zero rows |
| `max_attacks` | Largest numeric `attacks` value in the run, or null |
| `min_attacks` | Smallest numeric `attacks` value in the run, or null |
| `ipv4_count` | Rows whose `ip_version` is `ipv4` |
| `ipv6_count` | Rows whose `ip_version` is `ipv6` |
| `longest_observed_days` | Largest `observed_days` in the run, or 0 when none |
| `latest_last_seen` | Latest valid `last_seen` date in the run, or null |
| `ip_report_url_count` | Rows with a non-empty `ip_report_url` |

The CLIs also clamp `--max-results` to 1 to 1000, compute the Free-plan worst-case `maxTotalChargeUsd` from `min(maxResults, 100)` and memory, validate memory between 512 and 1024 MB, support JSON and CSV output and print the exact request with `--dry-run` without reading `APIFY_TOKEN`.

## Verified commands

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
python3 python/dshield_top_attackers_cli.py --max-results 3 --dry-run
node node/dshield_top_attackers_cli.mjs --max-results 20 --dry-run
```

## Sources

- https://apify.com/benthepythondev/dshield-top-attackers-scraper
- https://apify.com/benthepythondev/dshield-top-attackers-scraper.md
- https://apify.com/benthepythondev/dshield-top-attackers-scraper/api/openapi
- https://api.apify.com/v2/acts/dc4wvI874HRzst2DQ
- https://isc.sans.edu/api/
- https://isc.sans.edu/api/sources/attacks/100?json=1
- https://isc.sans.edu/robots.txt
- https://isc.sans.edu/ipinfo/91.191.209.198
- https://www.trustpilot.com/review/apify.com?page=3
- https://apify.com/lofomachines/ransomware-dark-web-data-breach-monitor
- https://apify.com/epctex/darkweb-scraper
- https://apify.com/crawland/ioc-lookup
- https://apify.com/obicodes/blacklist-reputation
- https://apify.com/lofomachines/ransomware-dark-web-data-breach-monitor/reviews
- https://apify.com/api/actor-text-reviews?actorId=scYwir4XYRtmzpR7X
- https://apify.com/api/actor-text-reviews?actorId=dc4wvI874HRzst2DQ
