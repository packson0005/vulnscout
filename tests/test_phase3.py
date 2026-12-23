"""Phase 3 tests — offline, using saved slices of the real EPSS and KEV feeds."""
import json
import tempfile
import unittest
from pathlib import Path

from vulnscout.risk import EPSS_BATCH, enrich, load_epss, load_kev, prioritize, priority

FX = Path(__file__).parent / "fixtures"
KEV = json.loads((FX / "kev_sample.json").read_text())
EPSS = json.loads((FX / "epss_sample.json").read_text())


class TestPriorityMatrix(unittest.TestCase):
    def test_kev_beats_everything(self):
        self.assertEqual(priority(cvss=2.0, epss=0.0, in_kev=True), "P1")

    def test_matrix_cells(self):
        cases = [
            (9.8, 0.9, "P1"), (9.8, 0.2, "P2"), (9.8, 0.01, "P3"),
            (7.5, 0.9, "P2"), (7.5, 0.2, "P3"), (7.5, 0.01, "P4"),
            (5.0, 0.9, "P3"), (5.0, 0.2, "P4"), (5.0, 0.01, "P4"),
            (2.0, 0.9, "P4"), (2.0, 0.2, "P5"), (2.0, 0.01, "P5"),
        ]
        for cvss, epss, want in cases:
            with self.subTest(cvss=cvss, epss=epss):
                self.assertEqual(priority(cvss, epss, False), want)

    def test_missing_scores_dont_crash(self):
        self.assertEqual(priority(None, None, False), "P5")


class TestFeeds(unittest.TestCase):
    def test_epss_strings_become_floats(self):
        scores = load_epss(["CVE-2017-3167"], fetch=lambda url: EPSS)
        self.assertAlmostEqual(scores["CVE-2017-3167"][0], 0.20231)

    def test_epss_batches_of_100(self):
        urls = []
        load_epss([f"CVE-2020-{i:05d}" for i in range(250)], fetch=lambda u: urls.append(u) or {"data": []})
        self.assertEqual(len(urls), 3)                       # 100 + 100 + 50
        self.assertEqual(urls[0].count("CVE-"), EPSS_BATCH)

    def test_kev_is_cached_for_a_day(self):
        calls = []
        with tempfile.TemporaryDirectory() as d:
            fetch = lambda u: calls.append(u) or KEV
            first = load_kev(fetch, cache_dir=d)
            second = load_kev(fetch, cache_dir=d)
        self.assertEqual(len(calls), 1)
        self.assertIn("CVE-2019-0211", first)
        self.assertEqual(first.keys(), second.keys())


class TestEnrich(unittest.TestCase):
    def cves(self):
        return [
            {"id": "CVE-2017-3167", "cvss": 9.8},   # scariest CVSS, but EPSS ~0.20, not in KEV
            {"id": "CVE-2019-0211", "cvss": 7.8},   # lower CVSS, but on KEV
            {"id": "CVE-2099-0001", "cvss": 5.0},   # no EPSS data at all
        ]

    def test_kev_jumps_ahead_of_higher_cvss(self):
        epss = {r["cve"]: (float(r["epss"]), float(r["percentile"])) for r in EPSS["data"]}
        kev = {v["cveID"]: v for v in KEV["vulnerabilities"]}
        out = enrich(self.cves(), epss, kev)
        self.assertEqual([c["id"] for c in out], ["CVE-2019-0211", "CVE-2017-3167", "CVE-2099-0001"])
        self.assertEqual([c["priority"] for c in out], ["P1", "P2", "P4"])
        self.assertTrue(out[0]["kev"])
        self.assertIsNone(out[2]["epss"])

    def test_prioritize_end_to_end(self):
        findings = [{"port": 8081, "cves": self.cves()}, {"port": 3000}]
        with tempfile.TemporaryDirectory() as d:
            prioritize(findings, kev_fetch=lambda u: KEV, epss_fetch=lambda u: EPSS, cache_dir=d)
        self.assertEqual(findings[0]["cves"][0]["priority"], "P1")
        self.assertNotIn("cves", findings[1])


if __name__ == "__main__":
    unittest.main()
