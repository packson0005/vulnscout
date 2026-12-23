"""Phase 2 tests — fully offline. We replay a saved NVD answer instead of calling the internet."""
import json
import tempfile
import unittest
from pathlib import Path

from vulnscout.cve import Cache, NVDClient, RateLimiter, best_cvss, parse_cve

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "nvd_apache_2.4.25.json").read_text())
CPE = "cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*"


class FakeFetch:
    """Pretends to be NVD. Records every URL we asked for."""

    def __init__(self, pages):
        self.pages, self.urls = list(pages), []

    def __call__(self, url):
        self.urls.append(url)
        return self.pages.pop(0)


class TestParsing(unittest.TestCase):
    def test_v31_preferred(self):
        cve = parse_cve(FIXTURE["vulnerabilities"][0])
        self.assertEqual(cve["id"], "CVE-2017-3167")
        self.assertEqual((cve["cvss"], cve["severity"], cve["cvss_version"]), (9.8, "CRITICAL", "3.1"))
        self.assertIn("authentication", cve["description"].lower())

    def test_v30_used_when_no_v31(self):
        cve = parse_cve(FIXTURE["vulnerabilities"][1])
        self.assertEqual(cve["cvss_version"], "3.0")

    def test_v2_severity_lives_outside_cvssData(self):
        metrics = {"cvssMetricV2": [{"type": "Primary", "baseSeverity": "HIGH",
                                     "cvssData": {"version": "2.0", "baseScore": 7.5}}]}
        self.assertEqual(best_cvss(metrics), (7.5, "HIGH", "2.0"))

    def test_no_score_yet(self):
        self.assertEqual(best_cvss({}), (None, None, None))


class TestClient(unittest.TestCase):
    def test_lookup_builds_correct_query_and_sorts(self):
        fake = FakeFetch([FIXTURE])
        cves = NVDClient(api_key="x", fetch=fake).lookup(CPE)
        self.assertIn("cpeName=cpe%3A2.3%3Aa%3Aapache%3Ahttp_server%3A2.4.25", fake.urls[0])
        self.assertTrue(fake.urls[0].endswith("&isVulnerable"))
        scores = [c["cvss"] for c in cves]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_pagination(self):
        one = FIXTURE["vulnerabilities"]
        page1 = {"resultsPerPage": 1, "totalResults": 2, "vulnerabilities": one[:1]}
        page2 = {"resultsPerPage": 1, "totalResults": 2, "vulnerabilities": one[1:2]}
        fake = FakeFetch([page1, page2])
        cves = NVDClient(api_key="x", fetch=fake).lookup(CPE)
        self.assertEqual(len(cves), 2)
        self.assertIn("startIndex=1", fake.urls[1])

    def test_cache_prevents_second_request(self):
        with tempfile.TemporaryDirectory() as d:
            cache = Cache(Path(d) / "t.sqlite")
            fake = FakeFetch([FIXTURE])  # only ONE page available; a 2nd call would crash
            client = NVDClient(api_key="x", cache=cache, fetch=fake)
            first = client.lookup(CPE)
            second = client.lookup(CPE)
            self.assertEqual(first, second)
            self.assertEqual(len(fake.urls), 1)

    def test_rate_limit_gaps(self):
        self.assertEqual(RateLimiter(has_key=False).gap, 6.0)
        self.assertEqual(RateLimiter(has_key=True).gap, 0.6)


if __name__ == "__main__":
    unittest.main()
