"""Phase 2 — CVE lookup: "which known broken locks does this product version have?"

ELI5: we take the product's official name tag (its CPE) to the giant library (NVD)
and ask "which CVEs list this exact version as vulnerable?". Then we write the answer
in our own notebook (a SQLite cache) so next time we don't have to walk to the library.

ATT&CK: T1592.002 Gather Victim Host Information: Software.

NVD API 2.0 facts (checked 2026-12-15):
  * Endpoint: https://services.nvd.nist.gov/rest/json/cves/2.0
  * cpeName=<CPE 2.3> + isVulnerable  -> only CVEs where that product IS the vulnerable
    part (without it, NVD also returns bugs in OTHER software that merely runs on it).
  * Rate limit: 5 requests / 30 s without a key, 50 / 30 s with one (header "apiKey").
  * Up to 2000 results per page; we follow startIndex for more.
"""
import json
import os
import sqlite3
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_CACHE = Path(__file__).resolve().parent.parent / "cache" / "nvd.sqlite"
CACHE_TTL = 24 * 3600          # re-ask NVD after one day; new CVEs appear daily
PAGE_SIZE = 2000

# Newest scoring system first. CVSS v4.0 is newest; v2 is the old 2007-era system.
CVSS_KEYS = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]


class NVDError(Exception):
    pass


def make_ssl_context():
    """HTTPS that still CHECKS certificates (never turn verification off).

    Python from python.org on macOS ships without trusted root certificates, so it can't
    verify any website. If that's the case, borrow the list macOS keeps in /etc/ssl/cert.pem.
    """
    ctx = ssl.create_default_context()
    if not ctx.get_ca_certs() and Path("/etc/ssl/cert.pem").exists() \
            and not os.environ.get("SSL_CERT_FILE"):
        ctx.load_verify_locations("/etc/ssl/cert.pem")
    return ctx


# ---------------------------------------------------------------- rate limiting
class RateLimiter:
    """Don't knock on NVD's door more often than they allow.

    Without a key: 5 requests per 30 s  -> wait 6 s between requests.
    With a key:   50 requests per 30 s  -> wait 0.6 s.
    """

    def __init__(self, has_key):
        self.gap = 0.6 if has_key else 6.0
        self.last = 0.0

    def wait(self):
        sleep_for = self.last + self.gap - time.monotonic()
        if sleep_for > 0:
            time.sleep(sleep_for)
        self.last = time.monotonic()


# ---------------------------------------------------------------- parsing
def best_cvss(metrics):
    """Pick the newest CVSS version NVD has for this CVE. Returns (score, severity, version)."""
    for key in CVSS_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        # Prefer NVD's own score ("Primary"); fall back to the vendor's ("Secondary").
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry["cvssData"]
        severity = data.get("baseSeverity") or entry.get("baseSeverity")  # v2 keeps it outside
        return data["baseScore"], severity, data["version"]
    return None, None, None


def parse_cve(item):
    """One NVD 'vulnerabilities[]' item -> a small, flat dict we care about."""
    cve = item["cve"]
    desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
    score, severity, version = best_cvss(cve.get("metrics", {}))
    return {
        "id": cve["id"],
        "published": cve.get("published", "")[:10],
        "cvss": score,
        "severity": severity,
        "cvss_version": version,
        "description": desc,
    }


# ---------------------------------------------------------------- cache
class Cache:
    """A tiny notebook: CPE -> (when we asked, the JSON answer)."""

    def __init__(self, path=DEFAULT_CACHE):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS cves (cpe TEXT PRIMARY KEY, fetched REAL, data TEXT)")

    def get(self, cpe, ttl=CACHE_TTL):
        row = self.db.execute("SELECT fetched, data FROM cves WHERE cpe = ?", (cpe,)).fetchone()
        if row and time.time() - row[0] < ttl:
            return json.loads(row[1])
        return None

    def put(self, cpe, cves):
        self.db.execute("INSERT OR REPLACE INTO cves VALUES (?, ?, ?)", (cpe, time.time(), json.dumps(cves)))
        self.db.commit()


# ---------------------------------------------------------------- the client
class NVDClient:
    def __init__(self, api_key=None, cache=None, fetch=None):
        self.api_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
        self.cache = cache
        self.limiter = RateLimiter(bool(self.api_key))
        self._fetch = fetch or self._http_get   # tests swap in a fake fetch (no internet)
        self._ssl = make_ssl_context()

    def _http_get(self, url):
        headers = {"User-Agent": "vulnscout/0.2"}
        if self.api_key:
            headers["apiKey"] = self.api_key     # API 2.0 wants the key in a header, not the URL
        for attempt in range(3):
            self.limiter.wait()
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30,
                                            context=self._ssl) as r:
                    return json.load(r)
            except urllib.error.HTTPError as e:
                if e.code in (403, 429, 503) and attempt < 2:   # "slow down" / busy: back off, retry
                    time.sleep(10 * (attempt + 1))
                    continue
                raise NVDError(f"NVD returned HTTP {e.code}") from e
            except urllib.error.URLError as e:
                raise NVDError(f"Could not reach NVD: {e.reason}") from e
        raise NVDError("NVD kept refusing requests")

    def lookup(self, cpe):
        """All CVEs where `cpe` is the vulnerable product, worst first."""
        if self.cache and (hit := self.cache.get(cpe)) is not None:
            return hit
        cves, start = [], 0
        while True:
            # "isVulnerable" is a flag with no value; urlencode can't do that, so add it by hand.
            query = urllib.parse.urlencode({"cpeName": cpe, "resultsPerPage": PAGE_SIZE, "startIndex": start})
            data = self._fetch(f"{NVD_URL}?{query}&isVulnerable")
            cves += [parse_cve(v) for v in data.get("vulnerabilities", [])]
            start += data.get("resultsPerPage", 0)
            if start >= data.get("totalResults", 0) or not data.get("resultsPerPage"):
                break
        cves.sort(key=lambda c: c["cvss"] or 0, reverse=True)
        if self.cache:
            self.cache.put(cpe, cves)
        return cves


def lookup_cves(cpe, client=None):
    return (client or NVDClient(cache=Cache())).lookup(cpe)
