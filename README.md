# DShield Top Attackers Scraper Starter: Python and Node.js CLI for SANS ISC Attacker IPs

Export SANS Internet Storm Center DShield top attacker IPs with the [DShield Top Attackers Scraper Apify Actor](https://apify.com/benthepythondev/dshield-top-attackers-scraper) in one terminal command. Each row returns `ip`, `attacks`, `report_count`, `first_seen`, `last_seen`, `ip_report_url`, `source` and `scraped_at`, plus starter fields `ip_version`, `observed_days`, `days_since_last_seen`, `attacks_rank`, `has_ip_report_url` and run totals. Python 3.9+ and Node.js 18+ clients share the same flags and have no third-party dependencies. You need only a free Apify API token; the SANS ISC DShield API is public and keyless.

The default input is `{"maxResults": 3}` and returns the first three rows of the upstream top-100 attacker list at run time. On December 17, 2026 those were `91.191.209.198`, `74.50.61.103` and `66.240.205.34`, with attack totals `8153`, `5888` and `4671` and `last_seen` values of `2026-12-17`. The Actor reads `https://isc.sans.edu/api/sources/attacks/100?json=1`, which returned 100 rows on that date, then slices to `maxResults`. A run therefore returns at most 100 rows even when `maxResults` is set above 100.

Last verified: December 17, 2026 against live Actor `dc4wvI874HRzst2DQ`, build `1.0.2`, run `6ftcxEP1FhcXVQ8eq` (3 rows, dataset `AXi9AfFEcfoz5o4fv`).

## Quick start

1. Create a free Apify account and copy an API token from [Apify Console - API and Integrations](https://console.apify.com/settings/integrations). The Free plan includes $5 of monthly platform usage.
2. Export the token in your shell:

```bash
export APIFY_TOKEN="apify_api_..."
```

3. Fetch 3 attacker rows with Python or Node.js:

```bash
python3 python/dshield_top_attackers_cli.py
node node/dshield_top_attackers_cli.mjs
```

4. Fetch 20 rows and write JSON plus CSV:

```bash
python3 python/dshield_top_attackers_cli.py --max-results 20 --output attackers.json --csv attackers.csv
```

5. Preview the request and worst-case charge without calling Apify or reading a token:

```bash
node node/dshield_top_attackers_cli.mjs --max-results 20 --dry-run
```

Both commands print a JSON array of attacker rows. Add `--output attackers.json` to save the full rows or `--csv attackers.csv` to write a flat table for a spreadsheet, database or join.

### curl equivalent

```bash
curl -sS -X POST "https://api.apify.com/v2/acts/benthepythondev~dshield-top-attackers-scraper/run-sync-get-dataset-items?maxTotalChargeUsd=0.00905&memory=512" \
  -H "Authorization: Bearer $APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"maxResults":3}'
```

For `maxResults=20` use `maxTotalChargeUsd=0.06005`. For 100 or more rows use `maxTotalChargeUsd=0.30005`, because the upstream endpoint returns at most 100 rows.

## What is included

| File | Purpose |
| --- | --- |
| `python/dshield_top_attackers_cli.py` | Zero-dependency Python 3.9+ CLI for `run-sync-get-dataset-items`, with `--max-results`, dry-run preview, computed charge cap, JSON and CSV output |
| `node/dshield_top_attackers_cli.mjs` | Zero-dependency Node.js 18+ ESM CLI with the same flags, validation, charge cap and dry-run output |
| `examples/sample-input.json` | Ready input for the default 3 attacker rows |
| `examples/sample-output.json` | Three real rows from live Actor run `6ftcxEP1FhcXVQ8eq` on December 17, 2026 (dataset `AXi9AfFEcfoz5o4fv`), plus starter derived fields |
| `tests/test_starter.py` | Offline unit tests for input clamping, cost caps, IP and date helpers, derived fields, ranks, CSV output, sample contracts and both CLIs in dry-run mode |
| `docs/starter-research.md` | Live pricing, adjacent listings, upstream API behavior, data rights and verification notes |
| `schema/input-schema.json` | Input schema copied from the Actor package |
| `schema/dataset-schema.json` | Dataset view schema copied from the Actor package |
| `schema/output-schema.json` | Output schema copied from the Actor package |
| `schema/actor-snapshot.json` | Live Actor identity, per-plan pricing, latest build and sample run snapshot |
| `skills/dshield-top-attackers-scraper-starter/SKILL.md` | Agent Skill for coding assistants |
| `llms.txt` | Short machine-readable map for coding agents |

## CLI options

| Option | Python | Node.js | Description |
| --- | --- | --- | --- |
| Max results | `--max-results 3` | `--max-results 3` | Maximum records saved to the dataset, 1 to 1000 (default 3). The upstream endpoint returns at most 100 rows. |
| Spending cap | `--max-charge 0.01` | `--max-charge 0.01` | Sent as Apify `maxTotalChargeUsd`. Default: computed worst case from row count and memory. |
| Timeout | `--timeout 300` | `--timeout 300` | Apify run timeout in seconds. |
| Memory | `--memory 512` | `--memory 512` | Apify run memory in MB, 512 to 1024 (default 512, keeps `apify-actor-start` at one event). |
| Token | `--token ...` | `--token ...` | Apify token. Default: `APIFY_TOKEN` environment variable. |
| JSON file | `--output attackers.json` | `--output attackers.json` | Write full rows to a file. |
| CSV file | `--csv attackers.csv` | `--csv attackers.csv` | Write the flat attacker table. |
| Dry run | `--dry-run` | `--dry-run` | Print the exact request, input and charge cap without calling Apify. |

Examples:

```bash
# Preview the request and spending cap before running
python3 python/dshield_top_attackers_cli.py --dry-run

# Fetch 20 rows and write JSON plus CSV
node node/dshield_top_attackers_cli.mjs --max-results 20 --output attackers.json --csv attackers.csv

# Set a lower spending ceiling than the computed worst case
python3 python/dshield_top_attackers_cli.py --max-results 20 --max-charge 0.03
```

The CLI clamps `--max-results` to 1 to 1000 before calling the Actor. Values above 100 are accepted by the schema, but the Actor still saves at most the 100 rows returned by the upstream endpoint.

## Output and derived fields

Every row keeps the Actor fields observed on live runs:

| Field | Meaning |
| --- | --- |
| `ip` | Attacking IPv4 or IPv6 address from SANS ISC. |
| `attacks` | Attack total reported by the source `attacks` field. |
| `report_count` | Report count taken from the source `count` field. |
| `first_seen` | First seen date from the source (`YYYY-MM-DD`). |
| `last_seen` | Last seen date from the source (`YYYY-MM-DD`). |
| `ip_report_url` | Link to the SANS ISC IP report page, `https://isc.sans.edu/ipinfo/{ip}`. |
| `source` | Constant `SANS Internet Storm Center`. |
| `scraped_at` | UTC ISO timestamp when the Actor built the row. |

The Actor's dataset overview schema lists `ip`, `attacks`, `report_count`, `first_seen`, `last_seen`, `source` and `scraped_at`. Live rows also include `ip_report_url` computed from `ip`, and the starter preserves it.

The starter adds fields that make an export easier to validate, sort and load into a spreadsheet or database:

| Field | Meaning |
| --- | --- |
| `ip_version` | `ipv4` or `ipv6` when `ip` parses as an IP address, else `null`. |
| `observed_days` | Whole days between `first_seen` and `last_seen` when both parse and the range is non-negative, else `null`. |
| `days_since_last_seen` | Whole days between `last_seen` and the UTC date of `scraped_at`, clamped to 0, or `null` when either date is unusable. |
| `attacks_rank` | One-based rank by `attacks` descending, with ties kept in input order; rows without a numeric `attacks` value get `null`. |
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

The Actor stores the upstream values as it receives them. The starter preserves every Actor field and adds the derived fields rather than rewriting Actor output.

## Cost formula

The Actor uses pay-per-event pricing with no monthly fee:

| Event | Free | Bronze | Silver | Gold | Platinum | Diamond |
| --- | --- | --- | --- | --- | --- | --- |
| `apify-actor-start` | $0.00005 | $0.000045 | $0.0000425 | $0.00004 | $0.0000375 | $0.000035 |
| `apify-default-dataset-item` | $0.003 | $0.0027 | $0.00255 | $0.0024 | $0.00225 | $0.0021 |

The Free plan price is $3.00 per 1,000 results. The Store page lists "from $2.40 / 1,000 results", which is the Gold plan rate; the Diamond plan rate is $2.10 per 1,000 results. The start event is charged once per GB of memory, minimum one event.

The starter requests `memory=512` so the start event is charged once and sends `maxTotalChargeUsd` equal to `ceil(memory / 1024) * $0.00005 + min(maxResults, 100) * $0.003` on the Free plan. For the default `maxResults=3` the cap is `$0.00905`; for `maxResults=20` it is `$0.06005`; for `maxResults=100` it is `$0.30005`; for the schema maximum `maxResults=1000` it is also `$0.30005` because the upstream endpoint returns at most 100 rows. The live 3-row sample run `6ftcxEP1FhcXVQ8eq` recorded `$0.000159` platform usage. The cap is a ceiling, not a fixed charge: Apify charges only for the result rows the Actor actually saves. Use `--dry-run` to inspect the exact request and cap before running, and `--max-charge` to set your own lower ceiling.

## What the Actor does, and what it does not do

The Actor validates `maxResults` as an integer clamped to 1 to 1000 (default 3), then sends `GET https://isc.sans.edu/api/sources/attacks/100?json=1` with a 90 second timeout, a descriptive User-Agent (`benthepythondev Apify Actor/1.0 (+https://apify.com/benthepythondev)`) and redirects enabled. It retries transient timeouts and HTTP 408, 425, 429, 500, 502, 503 and 504 responses up to 4 attempts with linear backoff (2, 4 and 6 seconds). If direct access fails, the deployed Actor can retry once through an Apify RESIDENTIAL proxy in the US. It maps `ip`, `attacks`, `count` to `report_count`, `firstseen` to `first_seen` and `lastseen` to `last_seen`, builds `ip_report_url` from `ip`, adds `source` and `scraped_at`, slices to `maxResults` and saves each row separately to the default dataset. A missing response or zero rows raises `RuntimeError` and fails the run.

The Actor does not sign in, require a SANS account, execute JavaScript, paginate, filter by date or score, or maintain state between runs. It returns the top 100 rows from one endpoint per run.

The source's own API notes say "DO NOT USE AS A BLOCKLIST. This data summarizes unfiltered reports and may include false positives." Treat the rows as observations to investigate, not as an automatic deny list.

## Data rights and attribution

The SANS ISC DShield API page describes the service as "provided as-is, on a 'best-effort' basis", says it does not currently require authentication, and asks callers to send a custom User-Agent with contact information. It also says: "Do not resell the data." and "It is ok to use this data for commercial purposes, for example to protect your own company's network. But again: do not resell". Review the current [DShield API page](https://isc.sans.edu/api/) before using or redistributing exports. The `isc.sans.edu` robots.txt disallows `/api` for general crawlers, so this starter relies on the documented public API rather than crawling site pages.

Every row keeps `source`, `ip_report_url` and `scraped_at`. Keep the run ID and observation time with any export, preserve attribution, and do not present the rows as a complete or verified blocklist. This is an independent MIT-licensed starter, not an official SANS or Apify product.

## FAQ

### Do I need a SANS ISC account or API key?

No. The Actor reads the public keyless DShield JSON endpoint and needs only an Apify API token. SANS ISC says it does not currently require authentication, though it asks callers to use a descriptive User-Agent and may add authentication in the future. If the upstream access policy changes, the Actor fails clearly instead of collecting data through an unrelated account.

### Why did I get fewer rows than maxResults?

The Actor requests `/api/sources/attacks/100`, which returned 100 rows on December 17, 2026. If you set `maxResults` above 100, the run still saves at most 100 rows. If you set a lower value, the Actor slices the response to that number.

### Can I use this data as a firewall blocklist?

No. The DShield API page explicitly says not to use the source list as a blocklist because it summarizes unfiltered reports and may include false positives. Use the rows for investigation, enrichment or alerting, and verify each address through your own controls.

### How do I run it on a schedule?

Save a Task or Schedule in Apify Console with the `maxResults` you want. Keep `maxResults` small while testing. A scheduled run with the default 3 rows has a worst-case Free-plan result charge of about $0.009 per run before platform usage.

### What happens when SANS ISC returns no rows?

The Actor raises an error and the run finishes FAILED with no result rows. Both CLIs surface the Apify error and exit non-zero. On December 17, 2026 the endpoint returned 100 rows, so an empty result would point to an upstream change or outage.

### Are duplicates removed?

The Actor returns the rows as the upstream endpoint supplies them for the single request. Use `ip` as the stable key and upsert in your downstream store if you collect multiple runs. The starter's `unique_ips` field counts distinct addresses within one run.

### Is this an official SANS or Apify product?

No. The Actor and this starter are independent products. SANS Internet Storm Center and DShield are named only to identify the data source.

## Attribution

Product: https://apify.com/benthepythondev/dshield-top-attackers-scraper

Data source: https://isc.sans.edu/api/ and https://isc.sans.edu/api/sources/attacks/100?json=1

Independent MIT-licensed starter. Not an official SANS, DShield or Apify product.
