import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

import dshield_top_attackers_cli as cli  # noqa: E402

RAW_ROWS = [
    {
        "ip": "91.191.209.198",
        "attacks": 8153,
        "report_count": 157503,
        "first_seen": "2022-06-13",
        "last_seen": "2026-12-17",
        "ip_report_url": "https://isc.sans.edu/ipinfo/91.191.209.198",
        "source": "SANS Internet Storm Center",
        "scraped_at": "2026-12-17T04:26:21.677761+00:00",
    },
    {
        "ip": "74.50.61.103",
        "attacks": 5888,
        "report_count": 126939,
        "first_seen": "2021-11-19",
        "last_seen": "2026-12-17",
        "ip_report_url": "https://isc.sans.edu/ipinfo/74.50.61.103",
        "source": "SANS Internet Storm Center",
        "scraped_at": "2026-12-17T04:26:21.677801+00:00",
    },
    {
        "ip": "66.240.205.34",
        "attacks": 4671,
        "report_count": 52502,
        "first_seen": "2021-09-11",
        "last_seen": "2026-12-17",
        "ip_report_url": "https://isc.sans.edu/ipinfo/66.240.205.34",
        "source": "SANS Internet Storm Center",
        "scraped_at": "2026-12-17T04:26:21.677816+00:00",
    },
]

INCOMPLETE_ROW = {
    "ip": "not-an-ip",
    "attacks": None,
    "report_count": "bad",
    "first_seen": "2026-02-30",
    "last_seen": "",
    "ip_report_url": "  ",
    "source": "SANS Internet Storm Center",
    "scraped_at": "not-a-timestamp",
}

IPV6_ROW = {
    "ip": "2001:db8::1",
    "attacks": 100,
    "report_count": 5,
    "first_seen": "2026-12-01",
    "last_seen": "2026-12-10",
    "ip_report_url": "",
    "source": "SANS Internet Storm Center",
    "scraped_at": "2026-12-17T00:00:00Z",
}


class DShieldStarterTests(unittest.TestCase):
    def test_build_input_defaults_and_clamping(self) -> None:
        self.assertEqual(cli.build_input(), {"maxResults": 3})
        self.assertEqual(cli.build_input(5000), {"maxResults": 1000})
        self.assertEqual(cli.build_input(0), {"maxResults": 1})
        self.assertEqual(cli.build_input(" 20 "), {"maxResults": 20})
        self.assertEqual(cli.build_input("not-a-number"), {"maxResults": 3})
        self.assertEqual(cli.build_input("-4"), {"maxResults": 1})
        self.assertEqual(cli.build_input(None), {"maxResults": 3})
        self.assertEqual(cli.build_input(True), {"maxResults": 3})

    def test_estimate_cap_and_run_url(self) -> None:
        default = cli.build_input()
        self.assertEqual(cli.max_rows(default), 3)
        self.assertAlmostEqual(cli.estimate_cap(default), 0.00905, places=6)
        twenty = cli.build_input(20)
        self.assertAlmostEqual(cli.estimate_cap(twenty), 0.06005, places=6)
        hundred = cli.build_input(100)
        self.assertAlmostEqual(cli.estimate_cap(hundred), 0.30005, places=6)
        maximum = cli.build_input(1000)
        self.assertEqual(cli.max_rows(maximum), 100)
        self.assertAlmostEqual(cli.estimate_cap(maximum), 0.30005, places=6)
        self.assertAlmostEqual(
            cli.estimate_cap(default, memory_mb=2048),
            0.0091,
            places=6,
        )
        url = cli.build_run_url(max_charge_usd=0.00905, memory_mb=512, timeout_secs=120)
        self.assertIn(
            "/acts/benthepythondev~dshield-top-attackers-scraper/run-sync-get-dataset-items?",
            url,
        )
        self.assertIn("maxTotalChargeUsd=0.00905", url)
        self.assertIn("timeout=120", url)
        self.assertIn("memory=512", url)

    def test_ip_date_and_presence_helpers(self) -> None:
        self.assertEqual(cli.ip_version("91.191.209.198"), "ipv4")
        self.assertEqual(cli.ip_version("2001:db8::1"), "ipv6")
        for bad in (None, "", "  ", "not-an-ip", "999.1.1.1", "01.2.3.4"):
            self.assertIsNone(cli.ip_version(bad), bad)
        self.assertEqual(
            cli.parse_date("2026-12-17").isoformat(),
            "2026-12-17",
        )
        for bad in (None, "", "2026/12/17", "2026-02-30", "17-12-2026"):
            self.assertIsNone(cli.parse_date(bad), bad)
        self.assertEqual(
            cli.observed_days({"first_seen": "2022-06-13", "last_seen": "2026-12-17"}),
            1648,
        )
        self.assertIsNone(
            cli.observed_days({"first_seen": "2026-12-17", "last_seen": "2022-06-13"})
        )
        self.assertIsNone(cli.observed_days({}))
        self.assertEqual(
            cli.days_since_last_seen(
                {"last_seen": "2026-12-17", "scraped_at": "2026-12-17T04:26:21+00:00"}
            ),
            0,
        )
        self.assertEqual(
            cli.days_since_last_seen(
                {"last_seen": "2026-12-10", "scraped_at": "2026-12-17T00:00:00Z"}
            ),
            7,
        )
        self.assertEqual(
            cli.days_since_last_seen(
                {"last_seen": "2026-12-20", "scraped_at": "2026-12-17T00:00:00Z"}
            ),
            0,
        )
        self.assertIsNone(cli.days_since_last_seen({"last_seen": "2026-12-17"}))
        self.assertTrue(
            cli.has_ip_report_url({"ip_report_url": "https://isc.sans.edu/ipinfo/x"})
        )
        self.assertFalse(cli.has_ip_report_url({"ip_report_url": " "}))
        self.assertFalse(cli.has_ip_report_url({}))

    def test_normalize_rows_adds_derived_fields_and_run_stats(self) -> None:
        rows = cli.normalize_rows(RAW_ROWS)
        self.assertEqual(len(rows), 3)
        first = rows[0]
        self.assertEqual(first["ip"], "91.191.209.198")
        self.assertEqual(first["ip_version"], "ipv4")
        self.assertEqual(first["observed_days"], 1648)
        self.assertEqual(first["days_since_last_seen"], 0)
        self.assertEqual(first["attacks_rank"], 1)
        self.assertTrue(first["has_ip_report_url"])
        self.assertEqual([row["attacks_rank"] for row in rows], [1, 2, 3])
        self.assertEqual(first["records_returned"], 3)
        self.assertEqual(first["unique_ips"], 3)
        self.assertEqual(first["total_attacks"], 18712)
        self.assertEqual(first["total_report_count"], 336944)
        self.assertAlmostEqual(first["average_attacks"], 6237.33, places=2)
        self.assertEqual(first["max_attacks"], 8153)
        self.assertEqual(first["min_attacks"], 4671)
        self.assertEqual(first["ipv4_count"], 3)
        self.assertEqual(first["ipv6_count"], 0)
        self.assertEqual(first["longest_observed_days"], 1923)
        self.assertEqual(first["latest_last_seen"], "2026-12-17")
        self.assertEqual(first["ip_report_url_count"], 3)

        edge = cli.normalize_rows([INCOMPLETE_ROW, IPV6_ROW])
        self.assertEqual(edge[0]["ip_version"], None)
        self.assertIsNone(edge[0]["observed_days"])
        self.assertIsNone(edge[0]["days_since_last_seen"])
        self.assertIsNone(edge[0]["attacks_rank"])
        self.assertFalse(edge[0]["has_ip_report_url"])
        self.assertEqual(edge[1]["ip_version"], "ipv6")
        self.assertEqual(edge[1]["observed_days"], 9)
        self.assertEqual(edge[1]["days_since_last_seen"], 7)
        self.assertEqual(edge[1]["attacks_rank"], 1)
        self.assertFalse(edge[1]["has_ip_report_url"])
        self.assertEqual(edge[0]["records_returned"], 2)
        self.assertEqual(edge[0]["unique_ips"], 2)
        self.assertEqual(edge[0]["total_attacks"], 100)
        self.assertEqual(edge[0]["total_report_count"], 5)
        self.assertEqual(edge[0]["average_attacks"], 100)
        self.assertEqual(edge[0]["max_attacks"], 100)
        self.assertEqual(edge[0]["min_attacks"], 100)
        self.assertEqual(edge[0]["ipv4_count"], 0)
        self.assertEqual(edge[0]["ipv6_count"], 1)
        self.assertEqual(edge[0]["longest_observed_days"], 9)
        self.assertEqual(edge[0]["latest_last_seen"], "2026-12-10")
        self.assertEqual(edge[0]["ip_report_url_count"], 0)

        tied = cli.normalize_rows(
            [
                {"ip": "1.1.1.1", "attacks": 100},
                {"ip": "2.2.2.2", "attacks": 100},
                {"ip": "3.3.3.3", "attacks": 50},
            ]
        )
        self.assertEqual([row["attacks_rank"] for row in tied], [1, 2, 3])
        self.assertEqual(cli.normalize_rows([]), [])
        empty = cli.normalize_rows([{"not": "a row"}])[0]
        self.assertEqual(empty["records_returned"], 1)
        self.assertEqual(empty["unique_ips"], 0)
        self.assertEqual(empty["total_attacks"], 0)
        self.assertEqual(empty["total_report_count"], 0)
        self.assertIsNone(empty["average_attacks"])
        self.assertIsNone(empty["max_attacks"])
        self.assertIsNone(empty["min_attacks"])
        self.assertEqual(empty["longest_observed_days"], 0)
        self.assertIsNone(empty["latest_last_seen"])

    def test_csv_output(self) -> None:
        rows = cli.normalize_rows(RAW_ROWS)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "attackers.csv"
            cli.write_csv(rows, str(path))
            with path.open(encoding="utf-8", newline="") as handle:
                parsed = list(csv.DictReader(handle))
        self.assertEqual(len(parsed), 3)
        self.assertEqual(
            list(parsed[0].keys()),
            cli.ACTOR_FIELDS + cli.DERIVED_FIELDS,
        )
        self.assertEqual(parsed[0]["ip"], "91.191.209.198")
        self.assertEqual(parsed[0]["has_ip_report_url"], "true")
        self.assertEqual(parsed[0]["observed_days"], "1648")
        self.assertEqual(parsed[0]["average_attacks"], "6237.33")
        self.assertEqual(parsed[0]["source"], "SANS Internet Storm Center")
        edge = cli.normalize_rows([INCOMPLETE_ROW])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "edge.csv"
            cli.write_csv(edge, str(path))
            with path.open(encoding="utf-8", newline="") as handle:
                parsed_edge = list(csv.DictReader(handle))
        self.assertEqual(parsed_edge[0]["attacks"], "")
        self.assertEqual(parsed_edge[0]["has_ip_report_url"], "false")

    def test_cli_dry_run_matches_python_and_node(self) -> None:
        args = [
            "--max-results",
            "20",
            "--max-charge",
            "0.05",
            "--timeout",
            "120",
            "--dry-run",
        ]
        py = subprocess.run(
            [sys.executable, "python/dshield_top_attackers_cli.py", *args],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=True,
        )
        node = subprocess.run(
            ["node", "node/dshield_top_attackers_cli.mjs", *args],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=True,
        )
        py_payload = json.loads(py.stdout)
        node_payload = json.loads(node.stdout)
        self.assertEqual(py_payload, node_payload)
        self.assertEqual(py_payload["input"], {"maxResults": 20})
        self.assertAlmostEqual(py_payload["max_total_charge_usd"], 0.05, places=6)
        self.assertAlmostEqual(py_payload["estimated_max_charge_usd"], 0.06005, places=6)
        self.assertEqual(py_payload["estimated_max_rows"], 20)
        self.assertEqual(py_payload["source_row_limit"], 100)
        self.assertIn("memory=512", py_payload["url"])
        self.assertIn("maxTotalChargeUsd=0.05000", py_payload["url"])
        self.assertIn("timeout=120", py_payload["url"])

    def test_cli_default_dry_run_cap_and_invalid_input(self) -> None:
        for cmd in (
            [sys.executable, "python/dshield_top_attackers_cli.py", "--dry-run"],
            ["node", "node/dshield_top_attackers_cli.mjs", "--dry-run"],
        ):
            result = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=True)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["input"], {"maxResults": 3})
            self.assertAlmostEqual(payload["max_total_charge_usd"], 0.00905, places=6)
            self.assertEqual(payload["estimated_max_rows"], 3)
        for cmd in (
            [
                sys.executable,
                "python/dshield_top_attackers_cli.py",
                "--max-results",
                "1000",
                "--dry-run",
            ],
            [
                "node",
                "node/dshield_top_attackers_cli.mjs",
                "--max-results",
                "1000",
                "--dry-run",
            ],
        ):
            result = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=True)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["input"], {"maxResults": 1000})
            self.assertAlmostEqual(payload["max_total_charge_usd"], 0.30005, places=6)
            self.assertEqual(payload["estimated_max_rows"], 100)
        for cmd in (
            [
                sys.executable,
                "python/dshield_top_attackers_cli.py",
                "--memory",
                "256",
                "--dry-run",
            ],
            ["node", "node/dshield_top_attackers_cli.mjs", "--memory", "256", "--dry-run"],
            [
                sys.executable,
                "python/dshield_top_attackers_cli.py",
                "--max-charge",
                "0",
                "--dry-run",
            ],
            ["node", "node/dshield_top_attackers_cli.mjs", "--max-charge", "0", "--dry-run"],
        ):
            result = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Input error", result.stderr)

    def test_sample_output_and_snapshot_contract(self) -> None:
        sample = json.loads((ROOT / "examples/sample-output.json").read_text(encoding="utf-8"))
        self.assertEqual(sample, cli.normalize_rows(RAW_ROWS))
        sample_input = json.loads((ROOT / "examples/sample-input.json").read_text(encoding="utf-8"))
        self.assertEqual(sample_input, {"maxResults": 3})
        snapshot = json.loads((ROOT / "schema/actor-snapshot.json").read_text(encoding="utf-8"))
        self.assertEqual(snapshot["actor"]["id"], "dc4wvI874HRzst2DQ")
        self.assertEqual(snapshot["actor"]["fullName"], "benthepythondev/dshield-top-attackers-scraper")
        self.assertEqual(snapshot["actor"]["title"], "DShield Top Attackers Scraper - Threat Intelligence")
        self.assertAlmostEqual(snapshot["pricing"]["apify-default-dataset-item"]["FREE"], 0.003, places=7)
        self.assertAlmostEqual(snapshot["pricing"]["apify-default-dataset-item"]["GOLD"], 0.0024, places=7)
        self.assertAlmostEqual(snapshot["pricing"]["apify-default-dataset-item"]["DIAMOND"], 0.0021, places=7)
        self.assertAlmostEqual(snapshot["pricing"]["apify-actor-start"]["FREE"], 0.00005, places=7)
        self.assertEqual(snapshot["storeOffer"], "from $2.40 / 1,000 results")
        self.assertEqual(snapshot["sampleRun"]["runId"], "6ftcxEP1FhcXVQ8eq")
        self.assertEqual(snapshot["sampleRun"]["datasetId"], "AXi9AfFEcfoz5o4fv")
        self.assertEqual(snapshot["sampleRun"]["rows"], 3)
        self.assertEqual(snapshot["sampleRun"]["buildNumber"], "1.0.2")
        self.assertEqual(snapshot["latestBuild"]["buildId"], "ai6UGL0WAIE52WBhA")
        self.assertEqual(snapshot["defaultRunOptions"]["memoryMbytes"], 512)
        self.assertEqual(snapshot["verifiedAt"], "2026-12-17")

    def test_schema_copies_are_valid(self) -> None:
        input_schema = json.loads((ROOT / "schema/input-schema.json").read_text(encoding="utf-8"))
        self.assertEqual(input_schema["properties"]["maxResults"]["default"], 3)
        self.assertEqual(input_schema["properties"]["maxResults"]["prefill"], 3)
        self.assertEqual(input_schema["properties"]["maxResults"]["minimum"], 1)
        self.assertEqual(input_schema["properties"]["maxResults"]["maximum"], 1000)
        self.assertEqual(input_schema["required"], [])
        dataset_schema = json.loads((ROOT / "schema/dataset-schema.json").read_text(encoding="utf-8"))
        fields = dataset_schema["views"]["overview"]["transformation"]["fields"]
        self.assertEqual(
            fields,
            ["ip", "attacks", "report_count", "first_seen", "last_seen", "source", "scraped_at"],
        )
        output_schema = json.loads((ROOT / "schema/output-schema.json").read_text(encoding="utf-8"))
        self.assertIn("results", output_schema["properties"])

    def test_readme_and_skill_contract(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for needle in (
            "https://apify.com/benthepythondev/dshield-top-attackers-scraper",
            "python/dshield_top_attackers_cli.py",
            "node/dshield_top_attackers_cli.mjs",
            "maxTotalChargeUsd",
            "maxResults",
            "isc.sans.edu/api/sources/attacks/100",
            "91.191.209.198",
            "ip_report_url",
            "observed_days",
            "0.00905",
            "0.06005",
            "0.30005",
        ):
            self.assertIn(needle, readme)
        for text in (readme,):
            self.assertNotIn("\u2014", text)
            self.assertNotIn("\u2013", text)
        skill = (ROOT / "skills/dshield-top-attackers-scraper-starter/SKILL.md").read_text(
            encoding="utf-8"
        )
        self.assertTrue(skill.startswith("---\nname: dshield-top-attackers-scraper-starter\n"))
        llms = (ROOT / "llms.txt").read_text(encoding="utf-8")
        self.assertIn("DShield Top Attackers", llms)
        self.assertIn("maxResults", llms)
        self.assertIn("ip_report_url", llms)
        self.assertIn("isc.sans.edu", llms)


if __name__ == "__main__":
    unittest.main()
