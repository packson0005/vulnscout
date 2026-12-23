"""Phase 3 — Risk prioritization: "which broken locks do we fix FIRST?"

ELI5: the library told us about 119 broken locks. Too many! So we check two more lists:
  * EPSS  = a hacking weather forecast: "92% chance a bad guy tries this lock in 30 days".
  * KEV   = CISA's wanted poster: "bad guys are breaking THIS lock right now".
Then we sort everything into buckets P1 (fix today) ... P5 (just FYI).

Sources (checked 2026-12-15):
  * EPSS: https://api.first.org/data/v1/epss?cve=CVE-A,CVE-B  (scores come back as strings;
          up to 100 results per page). Updated daily by FIRST.org.
  * KEV:  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
          (~2 MB, ~1,800 entries). We download once a day and keep a copy.
"""
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .cve import make_ssl_context

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE_DIR = Path(__file__).resolve().parent.parent / "cache"
DAY = 24 * 3600
EPSS_BATCH = 100


class FeedError(Exception):
    pass


def _get_json(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "vulnscout/0.3"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=make_ssl_context()) as r:
            return json.load(r)
    except (urllib.error.URLError, json.JSONDecodeError) as e:
        raise FeedError(f"Could not download {url}: {e}") from e


# ---------------------------------------------------------------- KEV
def load_kev(fetch=_get_json, cache_dir=CACHE_DIR, max_age=DAY):
    """Return {cve_id: kev_entry}. Re-downloads at most once a day."""
    path = Path(cache_dir) / "kev.json"
    if path.exists() and time.time() - path.stat().st_mtime < max_age:
        data = json.loads(path.read_text())
    else:
        data = fetch(KEV_URL)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
    return {v["cveID"]: v for v in data.get("vulnerabilities", [])}


# ---------------------------------------------------------------- EPSS
def load_epss(cve_ids, fetch=_get_json):
    """Return {cve_id: (epss, percentile)} as floats. Asks in batches of 100."""
    ids = sorted(set(cve_ids))
    scores = {}
    for i in range(0, len(ids), EPSS_BATCH):
        batch = ids[i:i + EPSS_BATCH]
        query = urllib.parse.urlencode({"cve": ",".join(batch), "limit": EPSS_BATCH}, safe=",")
        data = fetch(f"{EPSS_URL}?{query}")
        for row in data.get("data", []):
            # The API sends numbers as text ("0.20231"), so convert them.
            scores[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
    return scores


# ---------------------------------------------------------------- the decision
def priority(cvss, epss, in_kev):
    """The risk matrix from docs/02-metrics-and-matrices.md, as code.

    Rule 1: on the wanted poster (KEV)? -> P1, no matter what.
    Rule 2: otherwise, combine how BAD (CVSS) with how LIKELY (EPSS).
    """
    if in_kev:
        return "P1"
    cvss = cvss or 0.0
    epss = epss or 0.0
    likely = 2 if epss > 0.5 else 1 if epss >= 0.1 else 0     # column: unlikely / maybe / likely
    if cvss >= 9.0:
        row = ["P3", "P2", "P1"]
    elif cvss >= 7.0:
        row = ["P4", "P3", "P2"]
    elif cvss >= 4.0:
        row = ["P4", "P4", "P3"]
    else:
        row = ["P5", "P5", "P4"]
    return row[likely]


PRIORITY_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3, "P5": 4}


def enrich(cves, epss_scores, kev):
    """Add epss / kev / priority to each CVE dict and sort: most urgent first."""
    for c in cves:
        e = epss_scores.get(c["id"])
        k = kev.get(c["id"])
        c["epss"], c["epss_percentile"] = (e if e else (None, None))
        c["kev"] = bool(k)
        c["kev_date_added"] = k.get("dateAdded") if k else None
        c["ransomware"] = (k or {}).get("knownRansomwareCampaignUse") == "Known"
        c["priority"] = priority(c["cvss"], c["epss"], c["kev"])
    # Same bucket? Confirmed attacks (KEV) before predicted ones (EPSS), then by severity.
    cves.sort(key=lambda c: (PRIORITY_ORDER[c["priority"]], not c["kev"], -(c["epss"] or 0), -(c["cvss"] or 0)))
    return cves


def prioritize(findings, kev_fetch=_get_json, epss_fetch=_get_json, cache_dir=CACHE_DIR):
    """Phase 3 entry point: enrich every finding's CVE list in place."""
    all_ids = [c["id"] for f in findings for c in f.get("cves", [])]
    if not all_ids:
        return findings
    kev = load_kev(kev_fetch, cache_dir)
    epss = load_epss(all_ids, epss_fetch)
    for f in findings:
        if f.get("cves"):
            enrich(f["cves"], epss, kev)
    return findings
