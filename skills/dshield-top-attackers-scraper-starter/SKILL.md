---
name: dshield-top-attackers-scraper-starter
description: Fetch SANS ISC DShield top attacker IPs with the DShield Top Attackers Scraper Apify Actor. Returns JSON rows with ip, attacks, report_count, first_seen, last_seen, ip_report_url, source, scraped_at plus derived ip_version, observed_days, days_since_last_seen, attacks_rank, has_ip_report_url and run totals. Use for threat-intel exports, attacker IP review, CSV outputs and agent workflows in Python or Node.js. No SANS ISC account or API key needed.
---

# DShield Top Attackers Scraper Starter

## What this skill does

This skill runs the public [DShield Top Attackers Scraper Apify Actor](https://apify.com/benthepythondev/dshield-top-attackers-scraper) and returns SANS Internet Storm Center DShield top attacker IPs as structured JSON. Each row carries `ip`, `attacks`, `report_count`, `first_seen`, `last_seen`, `ip_report_url`, `source` and `scraped_at` plus starter fields `ip_version`, `observed_days`, `days_since_last_seen`, `attacks_rank`, `has_ip_report_url`, `records_returned`, `unique_ips`, `total_attacks`, `total_report_count`, `average_attacks`, `max_attacks`, `min_attacks`, `ipv4_count`, `ipv6_count`, `longest_observed_days`, `latest_last_seen` and `ip_report_url_count`. Only a free Apify token is needed.

Use it when a task asks for top attacking IP addresses, SANS ISC DShield threat-intel rows, attacker IP CSV exports or an IP report shortlist for a security workflow. The Actor reads `https://isc.sans.edu/api/sources/attacks/100?json=1` over HTTP and saves up to `maxResults` rows (at most 100) into the dataset. It does not sign in, execute JavaScript, paginate, filter by date, or score addresses. Treat the rows as source observations, never as an automatic blocklist.

## Setup

1. Get an Apify API token from [Apify Console](https://console.apify.com/settings/integrations) and export it as `APIFY_TOKEN`.
2. Run the bundled starter from this repository:

```bash
python3 python/dshield_top_attackers_cli.py --max-results 3 --output attackers.json --csv attackers.csv
```

3. Or call the Actor directly:

```bash
curl -sS -X POST "https://api.apify.com/v2/acts/benthepythondev~dshield-top-attackers-scraper/run-sync-get-dataset-items?maxTotalChargeUsd=0.00905&memory=512" \
  -H "Authorization: Bearer $APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"maxResults":3}'
```

4. Or use the Node.js client with the same flags:

```bash
node node/dshield_top_attackers_cli.mjs --max-results 3 --output attackers.json --csv attackers.csv
```

## Inputs

| Field | Type | Notes |
| --- | --- | --- |
| `maxResults` | integer | Maximum records saved to the dataset, 1 to 1000. Actor default and prefill are 3. The upstream endpoint returns at most 100 rows, so a run saves at most 100 rows. |

The CLI also accepts `--max-charge`, `--timeout`, `--memory` (512 to 1024), `--token`, `--output`, `--csv` and `--dry-run`.

## Output fields

| Field | Meaning |
| --- | --- |
| `ip` | Attacking IPv4 or IPv6 address from SANS ISC. |
| `attacks` | Attack total reported by the source `attacks` field. |
| `report_count` | Report count taken from the source `count` field. |
| `first_seen` | First seen date from the source (`YYYY-MM-DD`). |
| `last_seen` | Last seen date from the source (`YYYY-MM-DD`). |
| `ip_report_url` | Link to `https://isc.sans.edu/ipinfo/{ip}`. |
| `source` | Constant `SANS Internet Storm Center`. |
| `scraped_at` | UTC ISO timestamp when the Actor built the row. |
| `ip_version` | `ipv4` or `ipv6` when `ip` parses as an IP address, else `null`. |
| `observed_days` | Whole days between `first_seen` and `last_seen` when both parse and the range is non-negative, else `null`. |
| `days_since_last_seen` | Whole days between `last_seen` and the UTC date of `scraped_at`, clamped to 0, or `null` when either date is unusable. |
| `attacks_rank` | One-based rank by `attacks` descending, ties kept in input order; rows without numeric `attacks` get `null`. |
| `has_ip_report_url` | `true` when `ip_report_url` is a non-empty string. |
| `records_returned` | Number of attacker rows in the run. |
| `unique_ips` | Distinct non-empty `ip` values in the run. |
| `total_attacks` | Sum of numeric `attacks` values in the run. |
| `total_report_count` | Sum of numeric `report_count` values in the run. |
| `average_attacks` | Mean of numeric `attacks` values rounded to 2 decimals, or `null` for zero rows. |
| `max_attacks` | Largest numeric `attacks` value in the run, or `null`. |
| `min_attacks` | Smallest numeric `attacks` value in the run, or `null`. |
| `ipv4_count` | Rows whose `ip_version` is `ipv4`. |
| `ipv6_count` | Rows whose `ip_version` is `ipv6`. |
| `longest_observed_days` | Largest `observed_days` in the run, or `0` when none. |
| `latest_last_seen` | Latest valid `last_seen` date in the run, or `null`. |
| `ip_report_url_count` | Rows with a non-empty `ip_report_url`. |

## Cost rule

The Free Apify plan charges $0.003 per result ($3.00 per 1,000 results) plus a $0.00005 Actor Start event per GB of memory, minimum one event. Gold plans pay $0.0024 per result ($2.40 per 1,000 from the Store page) and $0.00004 per start event; Diamond is $0.0021 per result. The starter computes `maxTotalChargeUsd` as `ceil(memory / 1024) * $0.00005 + min(maxResults, 100) * $0.003`, sets `memory=512` so the start event is charged once, and prints the request with `--dry-run` before spending. Default input caps at `$0.00905`; `maxResults=20` caps at `$0.06005`; `maxResults=100` and `maxResults=1000` both cap at `$0.30005` because the upstream endpoint returns at most 100 rows. Apify charges only for rows actually saved.

## Limits and data quirks

The Actor sends `GET https://isc.sans.edu/api/sources/attacks/100?json=1` with a 90 second timeout, a descriptive User-Agent, redirects enabled and up to 4 attempts with linear backoff (2, 4 and 6 seconds) for transient errors. If direct access fails, the deployed Actor can retry once through an Apify RESIDENTIAL proxy in the US. It maps `ip`, `attacks`, `count` to `report_count`, `firstseen` to `first_seen` and `lastseen` to `last_seen`, builds `ip_report_url` from `ip`, adds `source` and `scraped_at`, and slices to `maxResults`. The endpoint returned 100 rows on December 17, 2026. When no rows are returned, the Actor fails the run instead of writing a sentinel row. The DShield API page warns "DO NOT USE AS A BLOCKLIST" because the summary contains unfiltered reports and may include false positives.

## Data rights

The [SANS ISC DShield API page](https://isc.sans.edu/api/) says the API is provided as-is on a best-effort basis, does not currently require authentication, and asks callers to send a custom User-Agent with contact information. It also says "Do not resell the data." and allows commercial use for protecting your own network. The `isc.sans.edu` robots.txt disallows `/api` for general crawlers, so rely on the documented public API rather than crawling site pages. Preserve `source`, `ip_report_url` and `scraped_at` together with the run time, and review current SANS ISC terms before redistributing exports. This is an independent MIT-licensed starter, not an official SANS or Apify product.

## Files

- `python/dshield_top_attackers_cli.py` and `node/dshield_top_attackers_cli.mjs`: zero-dependency CLIs with `--max-results`, `--dry-run`, `--output` and `--csv`
- `examples/sample-input.json` and `examples/sample-output.json`: real input and three rows from live run `6ftcxEP1FhcXVQ8eq`
- `docs/starter-research.md`: live pricing, adjacent listings, upstream API behavior and verification notes
- `schema/`: input, dataset, output and actor snapshot JSON
- `llms.txt`: compact repository map
