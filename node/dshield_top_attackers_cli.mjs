#!/usr/bin/env node
// Zero-dependency CLI starter for the DShield Top Attackers Scraper Apify Actor.
//
// Usage:
//   export APIFY_TOKEN="apify_api_..."
//   node node/dshield_top_attackers_cli.mjs
//   node node/dshield_top_attackers_cli.mjs --max-results 10
//   node node/dshield_top_attackers_cli.mjs --output attackers.json --csv attackers.csv
//   node node/dshield_top_attackers_cli.mjs --dry-run

import { writeFileSync } from "node:fs";
import { isIP } from "node:net";

const ACTOR_ID = "benthepythondev~dshield-top-attackers-scraper";
const API_BASE = "https://api.apify.com/v2";
const PRODUCT_URL = "https://apify.com/benthepythondev/dshield-top-attackers-scraper";
const TOKEN_URL = "https://console.apify.com/settings/integrations";
const DEFAULT_MAX_RESULTS = 3;
const MAX_RESULTS_LIMIT = 1000;
const SOURCE_ROW_LIMIT = 100;
const START_EVENT_USD = 0.00005;
const RESULT_EVENT_USD = 0.003;
const DEFAULT_MEMORY_MB = 512;
const MIN_MEMORY_MB = 512;
const MAX_MEMORY_MB = 1024;

const ACTOR_FIELDS = [
  "ip",
  "attacks",
  "report_count",
  "first_seen",
  "last_seen",
  "ip_report_url",
  "source",
  "scraped_at",
];

const DERIVED_FIELDS = [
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
];

const CSV_COLUMNS = [...ACTOR_FIELDS, ...DERIVED_FIELDS];

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const INT_RE = /^[+-]?\d+$/;

function parseIntStrict(value) {
  if (value === null || value === undefined || typeof value === "boolean") return null;
  if (typeof value === "number" && Number.isFinite(value)) return Math.trunc(value);
  if (typeof value === "string" && INT_RE.test(value.trim())) {
    return Number.parseInt(value.trim(), 10);
  }
  return null;
}

function buildInput(maxResults = DEFAULT_MAX_RESULTS) {
  const parsed = parseIntStrict(maxResults);
  const maxInt = parsed === null ? DEFAULT_MAX_RESULTS : parsed;
  return { maxResults: Math.max(1, Math.min(MAX_RESULTS_LIMIT, maxInt)) };
}

function maxRows(actorInput) {
  const limit = parseIntStrict(actorInput.maxResults);
  if (limit === null) return 0;
  return Math.min(Math.max(0, limit), SOURCE_ROW_LIMIT);
}

function estimateCap(actorInput, memoryMb = DEFAULT_MEMORY_MB) {
  const rows = maxRows(actorInput);
  const startEvents = Math.max(1, Math.ceil(Number(memoryMb) / 1024));
  return Number((startEvents * START_EVENT_USD + rows * RESULT_EVENT_USD).toFixed(6));
}

function buildRunUrl(maxChargeUsd = null, timeoutSecs = null, memoryMb = null, apiBase = API_BASE) {
  const params = new URLSearchParams();
  if (maxChargeUsd !== null) params.set("maxTotalChargeUsd", Number(maxChargeUsd).toFixed(5));
  if (timeoutSecs !== null) params.set("timeout", String(Number.parseInt(timeoutSecs, 10)));
  if (memoryMb !== null) params.set("memory", String(Number.parseInt(memoryMb, 10)));
  const query = params.toString();
  return `${apiBase}/acts/${ACTOR_ID}/run-sync-get-dataset-items${query ? `?${query}` : ""}`;
}

function round2(value) {
  return Math.floor(value * 100 + 0.5) / 100;
}

function ipVersion(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  const version = isIP(value.trim());
  if (version === 4) return "ipv4";
  if (version === 6) return "ipv6";
  return null;
}

function parseDate(value) {
  if (value === null || value === undefined) return null;
  const text = String(value).trim();
  if (!DATE_RE.test(text)) return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
  const year = Number.parseInt(match[1], 10);
  const month = Number.parseInt(match[2], 10);
  const day = Number.parseInt(match[3], 10);
  const parsed = new Date(Date.UTC(year, month - 1, day));
  if (
    parsed.getUTCFullYear() !== year ||
    parsed.getUTCMonth() !== month - 1 ||
    parsed.getUTCDate() !== day
  ) {
    return null;
  }
  return parsed;
}

function parseScrapedDate(value) {
  if (value === null || value === undefined) return null;
  const text = String(value).trim();
  if (!text) return null;
  const parsed = new Date(text);
  if (Number.isNaN(parsed.getTime())) return null;
  return new Date(Date.UTC(parsed.getUTCFullYear(), parsed.getUTCMonth(), parsed.getUTCDate()));
}

function observedDays(row) {
  const first = parseDate(row.first_seen);
  const last = parseDate(row.last_seen);
  if (first === null || last === null) return null;
  const diff = Math.round((last.getTime() - first.getTime()) / 86400000);
  return diff >= 0 ? diff : null;
}

function daysSinceLastSeen(row) {
  const scraped = parseScrapedDate(row.scraped_at);
  const last = parseDate(row.last_seen);
  if (scraped === null || last === null) return null;
  const diff = Math.round((scraped.getTime() - last.getTime()) / 86400000);
  return Math.max(0, diff);
}

function hasIpReportUrl(row) {
  return typeof row.ip_report_url === "string" && Boolean(row.ip_report_url.trim());
}

function computeRanks(rows, field) {
  const ranks = rows.map(() => null);
  const valued = [];
  rows.forEach((row, index) => {
    const value = parseIntStrict(row[field]);
    if (value !== null) valued.push({ value, index });
  });
  valued.sort((a, b) => (b.value - a.value) || (a.index - b.index));
  valued.forEach((item, position) => {
    ranks[item.index] = position + 1;
  });
  return ranks;
}

function rowFields(row, attacksRank) {
  return {
    ip_version: ipVersion(row.ip),
    observed_days: observedDays(row),
    days_since_last_seen: daysSinceLastSeen(row),
    attacks_rank: attacksRank,
    has_ip_report_url: hasIpReportUrl(row),
  };
}

function runStats(rows) {
  const ips = new Set(
    rows
      .map((row) => (typeof row.ip === "string" ? row.ip.trim() : ""))
      .filter((value) => value),
  );
  const attacks = rows
    .map((row) => parseIntStrict(row.attacks))
    .filter((value) => value !== null);
  const reports = rows
    .map((row) => parseIntStrict(row.report_count))
    .filter((value) => value !== null);
  const spans = rows.map((row) => observedDays(row)).filter((value) => value !== null);
  const lastSeenValues = [
    ...new Set(
      rows
        .filter((row) => parseDate(row.last_seen) !== null)
        .map((row) => String(row.last_seen).trim()),
    ),
  ].sort();
  const average = attacks.length
    ? round2(attacks.reduce((sum, value) => sum + value, 0) / attacks.length)
    : null;
  return {
    records_returned: rows.length,
    unique_ips: ips.size,
    total_attacks: attacks.reduce((sum, value) => sum + value, 0),
    total_report_count: reports.reduce((sum, value) => sum + value, 0),
    average_attacks: average,
    max_attacks: attacks.length ? Math.max(...attacks) : null,
    min_attacks: attacks.length ? Math.min(...attacks) : null,
    ipv4_count: rows.filter((row) => ipVersion(row.ip) === "ipv4").length,
    ipv6_count: rows.filter((row) => ipVersion(row.ip) === "ipv6").length,
    longest_observed_days: spans.length ? Math.max(...spans) : 0,
    latest_last_seen: lastSeenValues.length ? lastSeenValues[lastSeenValues.length - 1] : null,
    ip_report_url_count: rows.filter((row) => hasIpReportUrl(row)).length,
  };
}

function normalizeRows(rows) {
  const raw = rows.filter((row) => row !== null && typeof row === "object" && !Array.isArray(row));
  const ranks = computeRanks(raw, "attacks");
  const normalized = raw.map((row, index) => ({ ...row, ...rowFields(row, ranks[index]) }));
  const stats = runStats(normalized);
  return normalized.map((row) => ({ ...row, ...stats }));
}

function csvCell(value) {
  if (value === null || value === undefined) return "";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (Array.isArray(value)) {
    return value
      .filter((item) => item !== null && item !== undefined)
      .map(csvCell)
      .join("; ");
  }
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function csvValue(text) {
  if (/[",\r\n]/.test(text)) return `"${text.replaceAll('"', '""')}"`;
  return text;
}

function writeCsv(rows, path) {
  const lines = [CSV_COLUMNS.join(",")];
  for (const row of rows) {
    lines.push(CSV_COLUMNS.map((column) => csvValue(csvCell(row[column]))).join(","));
  }
  writeFileSync(path, `${lines.join("\n")}\n`, "utf8");
}

function summarize(rows) {
  if (!rows.length) return "0 attacker records returned";
  const stats = runStats(rows);
  return (
    `${stats.records_returned} attacker record(s), ` +
    `${stats.unique_ips} unique IP(s), ` +
    `${stats.total_attacks} total attacks`
  );
}

function parseArgs(argv) {
  const args = {
    maxResults: DEFAULT_MAX_RESULTS,
    maxCharge: null,
    timeout: null,
    memory: DEFAULT_MEMORY_MB,
    token: null,
    output: null,
    csvPath: null,
    dryRun: false,
  };
  const valueFlags = new Map([
    ["--max-results", "maxResults"],
    ["--max-charge", "maxCharge"],
    ["--timeout", "timeout"],
    ["--memory", "memory"],
    ["--token", "token"],
    ["--output", "output"],
    ["--csv", "csvPath"],
  ]);
  for (let i = 0; i < argv.length; i += 1) {
    const item = argv[i];
    if (item === "--dry-run") {
      args.dryRun = true;
      continue;
    }
    if (item === "--help" || item === "-h") {
      printHelp();
      process.exit(0);
    }
    if (!valueFlags.has(item)) {
      fail(`unknown option ${item}`);
    }
    const key = valueFlags.get(item);
    i += 1;
    if (i >= argv.length) fail(`${item} requires a value`);
    const raw = argv[i];
    if (["maxResults", "timeout", "memory"].includes(key)) {
      if (!/^-?\d+$/.test(raw)) fail(`${item} requires an integer`);
      args[key] = Number.parseInt(raw, 10);
    } else if (key === "maxCharge") {
      const num = Number(raw);
      if (!Number.isFinite(num)) fail(`${item} requires a number`);
      args[key] = num;
    } else {
      args[key] = raw;
    }
  }
  return args;
}

function printHelp() {
  console.log(
    [
      "Fetch DShield top attacker IPs with the DShield Top Attackers Scraper Apify Actor.",
      "",
      "Options:",
      "  --max-results N      Maximum records saved to the dataset, 1-1000 (default 3; upstream returns at most 100)",
      "  --max-charge USD     Apify maxTotalChargeUsd cap; defaults to the computed worst case",
      "  --timeout SECS       Apify run timeout in seconds",
      "  --memory MB          Apify run memory in MB, 512-1024 (default 512)",
      "  --token TOKEN        Apify token (default: APIFY_TOKEN environment variable)",
      "  --output FILE        Write the full JSON rows to this file",
      "  --csv FILE           Write a flat CSV to this file",
      "  --dry-run            Print the request without calling Apify",
      "",
      `Actor page: ${PRODUCT_URL}`,
    ].join("\n"),
  );
}

function fail(message) {
  console.error(`Input error: ${message}`);
  process.exit(2);
}

async function fetchRows(actorInput, token, maxChargeUsd, timeoutSecs, memoryMb) {
  const url = buildRunUrl(maxChargeUsd, timeoutSecs, memoryMb);
  let response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        "User-Agent": "starter-dshield-top-attackers-scraper/1.0",
      },
      body: JSON.stringify(actorInput),
    });
  } catch (error) {
    throw new Error(`Could not reach the Apify API: ${error.message}`);
  }
  const text = await response.text();
  if (!response.ok) {
    throw new Error(`Apify API returned HTTP ${response.status}: ${text.slice(0, 500)}`);
  }
  let payload;
  try {
    payload = JSON.parse(text);
  } catch {
    throw new Error(`Unexpected response from the Apify API: ${text.slice(0, 500)}`);
  }
  if (!Array.isArray(payload)) {
    throw new Error(`Unexpected response from the Apify API: ${text.slice(0, 500)}`);
  }
  return payload;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.memory < MIN_MEMORY_MB || args.memory > MAX_MEMORY_MB) {
    fail(`--memory must be between ${MIN_MEMORY_MB} and ${MAX_MEMORY_MB}`);
  }
  const payload = buildInput(args.maxResults);
  const computedCap = estimateCap(payload, args.memory);
  const cap = args.maxCharge !== null ? args.maxCharge : computedCap;
  if (!(cap > 0)) fail("--max-charge must be greater than 0");
  const url = buildRunUrl(cap, args.timeout, args.memory);
  if (args.dryRun) {
    console.log(
      JSON.stringify(
        {
          url,
          input: payload,
          max_total_charge_usd: cap,
          estimated_max_charge_usd: computedCap,
          estimated_max_rows: maxRows(payload),
          source_row_limit: SOURCE_ROW_LIMIT,
        },
        null,
        2,
      ),
    );
    return;
  }
  const token = args.token || process.env.APIFY_TOKEN || "";
  if (!token) {
    console.error(
      `Missing APIFY_TOKEN. Get a free token at ${TOKEN_URL} and export APIFY_TOKEN.`,
    );
    process.exit(2);
  }
  let rows;
  try {
    rows = await fetchRows(payload, token, cap, args.timeout, args.memory);
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
  const normalized = normalizeRows(rows);
  if (args.output) {
    writeFileSync(args.output, `${JSON.stringify(normalized, null, 2)}\n`, "utf8");
  }
  if (args.csvPath) {
    writeCsv(normalized, args.csvPath);
  }
  if (args.output || args.csvPath) {
    console.error(summarize(normalized));
    if (args.output) console.error(`JSON: ${args.output}`);
    if (args.csvPath) console.error(`CSV: ${args.csvPath}`);
  } else {
    console.log(JSON.stringify(normalized, null, 2));
  }
}

await main();
