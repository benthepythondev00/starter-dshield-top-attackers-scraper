#!/usr/bin/env python3
"""Zero-dependency CLI starter for the DShield Top Attackers Scraper Apify Actor.

Usage:
    export APIFY_TOKEN="apify_api_..."
    python3 python/dshield_top_attackers_cli.py
    python3 python/dshield_top_attackers_cli.py --max-results 10
    python3 python/dshield_top_attackers_cli.py --output attackers.json --csv attackers.csv
    python3 python/dshield_top_attackers_cli.py --dry-run
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import math
import os
import re
import sys
from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ACTOR_ID = "benthepythondev~dshield-top-attackers-scraper"
API_BASE = "https://api.apify.com/v2"
PRODUCT_URL = "https://apify.com/benthepythondev/dshield-top-attackers-scraper"
TOKEN_URL = "https://console.apify.com/settings/integrations"
DEFAULT_MAX_RESULTS = 3
MAX_RESULTS_LIMIT = 1000
SOURCE_ROW_LIMIT = 100
START_EVENT_USD = 0.00005
RESULT_EVENT_USD = 0.003
DEFAULT_MEMORY_MB = 512
MIN_MEMORY_MB = 512
MAX_MEMORY_MB = 1024
IPINFO_BASE = "https://isc.sans.edu/ipinfo/"

ACTOR_FIELDS = [
    "ip",
    "attacks",
    "report_count",
    "first_seen",
    "last_seen",
    "ip_report_url",
    "source",
    "scraped_at",
]

DERIVED_FIELDS = [
    "ip_version",
    "observed_days",
    "days_since_last_seen",
    "attacks_rank",
    "has_ip_report_url",
    "records_returned",
    "unique_ips",
    "total_attacks",
    "total_report_count",
    "average_attacks",
    "max_attacks",
    "min_attacks",
    "ipv4_count",
    "ipv6_count",
    "longest_observed_days",
    "latest_last_seen",
    "ip_report_url_count",
]

CSV_COLUMNS = ACTOR_FIELDS + DERIVED_FIELDS

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
INT_RE = re.compile(r"^[+-]?\d+$")


def parse_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return None
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if INT_RE.match(text):
            return int(text)
    return None


def build_input(max_results: Any = DEFAULT_MAX_RESULTS) -> Dict[str, Any]:
    """Build the Actor input object, keeping only values the input schema accepts."""
    parsed = parse_int(max_results)
    max_int = DEFAULT_MAX_RESULTS if parsed is None else parsed
    return {"maxResults": max(1, min(MAX_RESULTS_LIMIT, max_int))}


def max_rows(actor_input: Dict[str, Any]) -> int:
    """The upstream endpoint returns at most 100 rows, so the Actor saves at most that."""
    limit = parse_int(actor_input.get("maxResults"))
    if limit is None:
        limit = 0
    return min(max(0, limit), SOURCE_ROW_LIMIT)


def estimate_cap(actor_input: Dict[str, Any], memory_mb: int = DEFAULT_MEMORY_MB) -> float:
    """Worst-case Free-plan charge: start events plus at most 100 result rows."""
    rows = max_rows(actor_input)
    start_events = max(1, math.ceil(int(memory_mb) / 1024))
    return round(start_events * START_EVENT_USD + rows * RESULT_EVENT_USD, 6)


def build_run_url(
    max_charge_usd: Optional[float] = None,
    timeout_secs: Optional[int] = None,
    memory_mb: Optional[int] = None,
    api_base: str = API_BASE,
) -> str:
    params: Dict[str, Any] = {}
    if max_charge_usd is not None:
        params["maxTotalChargeUsd"] = f"{float(max_charge_usd):.5f}"
    if timeout_secs is not None:
        params["timeout"] = int(timeout_secs)
    if memory_mb is not None:
        params["memory"] = int(memory_mb)
    query = f"?{urlencode(params)}" if params else ""
    return f"{api_base}/acts/{ACTOR_ID}/run-sync-get-dataset-items{query}"


def _round2(value: float) -> float:
    return math.floor(value * 100 + 0.5) / 100


def ip_version(value: Any) -> Optional[str]:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return "ipv4" if parsed.version == 4 else "ipv6"


def parse_date(value: Any) -> Optional[date]:
    if value is None:
        return None
    text = str(value).strip()
    if not DATE_RE.match(text):
        return None
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def parse_scraped_date(value: Any) -> Optional[date]:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.date()
    return parsed.astimezone(timezone.utc).date()


def observed_days(row: Dict[str, Any]) -> Optional[int]:
    first = parse_date(row.get("first_seen"))
    last = parse_date(row.get("last_seen"))
    if first is None or last is None:
        return None
    diff = (last - first).days
    return diff if diff >= 0 else None


def days_since_last_seen(row: Dict[str, Any]) -> Optional[int]:
    scraped = parse_scraped_date(row.get("scraped_at"))
    last = parse_date(row.get("last_seen"))
    if scraped is None or last is None:
        return None
    return max(0, (scraped - last).days)


def has_ip_report_url(row: Dict[str, Any]) -> bool:
    value = row.get("ip_report_url")
    return isinstance(value, str) and bool(value.strip())


def _compute_ranks(rows: List[Dict[str, Any]], field: str) -> List[Optional[int]]:
    ranks: List[Optional[int]] = [None] * len(rows)
    valued = []
    for index, row in enumerate(rows):
        value = parse_int(row.get(field))
        if value is not None:
            valued.append((value, index))
    valued.sort(key=lambda pair: (-pair[0], pair[1]))
    for rank, (_, index) in enumerate(valued, 1):
        ranks[index] = rank
    return ranks


def _row_fields(row: Dict[str, Any], attacks_rank: Optional[int]) -> Dict[str, Any]:
    return {
        "ip_version": ip_version(row.get("ip")),
        "observed_days": observed_days(row),
        "days_since_last_seen": days_since_last_seen(row),
        "attacks_rank": attacks_rank,
        "has_ip_report_url": has_ip_report_url(row),
    }


def run_stats(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    ips = {
        row.get("ip").strip()
        for row in rows
        if isinstance(row.get("ip"), str) and row.get("ip").strip()
    }
    attacks = [
        value
        for value in (parse_int(row.get("attacks")) for row in rows)
        if value is not None
    ]
    reports = [
        value
        for value in (parse_int(row.get("report_count")) for row in rows)
        if value is not None
    ]
    spans = [
        value for value in (observed_days(row) for row in rows) if value is not None
    ]
    last_seen_values = sorted(
        {
            str(row.get("last_seen")).strip()
            for row in rows
            if parse_date(row.get("last_seen")) is not None
        }
    )
    average = _round2(sum(attacks) / len(attacks)) if attacks else None
    if average is not None and float(average).is_integer():
        average = int(average)
    return {
        "records_returned": len(rows),
        "unique_ips": len(ips),
        "total_attacks": sum(attacks),
        "total_report_count": sum(reports),
        "average_attacks": average,
        "max_attacks": max(attacks) if attacks else None,
        "min_attacks": min(attacks) if attacks else None,
        "ipv4_count": sum(1 for row in rows if ip_version(row.get("ip")) == "ipv4"),
        "ipv6_count": sum(1 for row in rows if ip_version(row.get("ip")) == "ipv6"),
        "longest_observed_days": max(spans) if spans else 0,
        "latest_last_seen": last_seen_values[-1] if last_seen_values else None,
        "ip_report_url_count": sum(1 for row in rows if has_ip_report_url(row)),
    }


def normalize_rows(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Keep every Actor field and add derived attacker fields plus run totals."""
    raw = [row for row in rows if isinstance(row, dict)]
    ranks = _compute_ranks(raw, "attacks")
    normalized = [
        {**row, **_row_fields(row, rank)} for row, rank in zip(raw, ranks)
    ]
    stats = run_stats(normalized)
    return [{**row, **stats} for row in normalized]


def normalize_row(row: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    rows = normalize_rows([row])
    return rows[0] if rows else None


def _csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return "; ".join(_csv_cell(item) for item in value if item is not None)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def write_csv(rows: List[Dict[str, Any]], path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(CSV_COLUMNS)
        for row in rows:
            writer.writerow([_csv_cell(row.get(column)) for column in CSV_COLUMNS])


def fetch(
    actor_input: Dict[str, Any],
    token: str,
    max_charge_usd: Optional[float] = None,
    timeout_secs: Optional[int] = None,
    memory_mb: Optional[int] = None,
) -> List[Dict[str, Any]]:
    url = build_run_url(
        max_charge_usd=max_charge_usd,
        timeout_secs=timeout_secs,
        memory_mb=memory_mb,
    )
    body = json.dumps(actor_input).encode("utf-8")
    request = Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "starter-dshield-top-attackers-scraper/1.0",
        },
    )
    try:
        with urlopen(request, timeout=900) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        raise RuntimeError(f"Apify API returned HTTP {exc.code}: {detail}") from exc
    except URLError as exc:
        raise RuntimeError(f"Could not reach the Apify API: {exc.reason}") from exc
    if not isinstance(payload, list):
        raise RuntimeError(f"Unexpected response from the Apify API: {str(payload)[:500]}")
    return payload


def summarize(rows: List[Dict[str, Any]]) -> str:
    if not rows:
        return "0 attacker records returned"
    stats = run_stats(rows)
    return (
        f"{stats['records_returned']} attacker record(s), "
        f"{stats['unique_ips']} unique IP(s), "
        f"{stats['total_attacks']} total attacks"
    )


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Fetch DShield top attacker IPs with the DShield Top Attackers Scraper Apify Actor.",
        epilog=f"Actor page: {PRODUCT_URL}",
    )
    parser.add_argument(
        "--max-results",
        type=int,
        default=DEFAULT_MAX_RESULTS,
        help="Maximum records saved to the dataset, 1-1000 (default 3; upstream returns at most 100)",
    )
    parser.add_argument(
        "--max-charge",
        type=float,
        default=None,
        help="Apify maxTotalChargeUsd cap; defaults to the computed worst case",
    )
    parser.add_argument("--timeout", type=int, default=None, help="Apify run timeout in seconds")
    parser.add_argument(
        "--memory",
        type=int,
        default=DEFAULT_MEMORY_MB,
        help="Apify run memory in MB, 512-1024 (default 512)",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="Apify token (default: APIFY_TOKEN environment variable)",
    )
    parser.add_argument("--output", default=None, help="Write the full JSON rows to this file")
    parser.add_argument("--csv", dest="csv_path", default=None, help="Write a flat CSV to this file")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the request without calling Apify",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if args.memory < MIN_MEMORY_MB or args.memory > MAX_MEMORY_MB:
        print(
            f"Input error: --memory must be between {MIN_MEMORY_MB} and {MAX_MEMORY_MB}",
            file=sys.stderr,
        )
        return 2
    payload = build_input(max_results=args.max_results)
    computed_cap = estimate_cap(payload, args.memory)
    cap = args.max_charge if args.max_charge is not None else computed_cap
    if cap <= 0:
        print("Input error: --max-charge must be greater than 0", file=sys.stderr)
        return 2
    url = build_run_url(max_charge_usd=cap, timeout_secs=args.timeout, memory_mb=args.memory)
    if args.dry_run:
        print(
            json.dumps(
                {
                    "url": url,
                    "input": payload,
                    "max_total_charge_usd": cap,
                    "estimated_max_charge_usd": computed_cap,
                    "estimated_max_rows": max_rows(payload),
                    "source_row_limit": SOURCE_ROW_LIMIT,
                },
                indent=2,
            )
        )
        return 0
    token = args.token or os.environ.get("APIFY_TOKEN", "")
    if not token:
        print(
            f"Missing APIFY_TOKEN. Get a free token at {TOKEN_URL} and export APIFY_TOKEN.",
            file=sys.stderr,
        )
        return 2
    try:
        rows = fetch(
            payload,
            token,
            max_charge_usd=cap,
            timeout_secs=args.timeout,
            memory_mb=args.memory,
        )
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    normalized = normalize_rows(rows)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            json.dump(normalized, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
    if args.csv_path:
        write_csv(normalized, args.csv_path)
    if args.output or args.csv_path:
        print(summarize(normalized), file=sys.stderr)
        if args.output:
            print(f"JSON: {args.output}", file=sys.stderr)
        if args.csv_path:
            print(f"CSV: {args.csv_path}", file=sys.stderr)
    else:
        print(json.dumps(normalized, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
