"""Phase 4 — Reporting: turn scan data into something a human can act on.

ELI5: the robot's notes are messy. This writes a neat report card:
  1. the short version (for the boss)       4. what a human double-checked
  2. what to fix first                      5. what changed since last time
  3. every open door                        6. what this scan can NOT tell you

Security note: banners, versions and CVE text come from OTHER computers. A hostile server
could answer "Server: <script>...". So every value goes through esc() before it enters the
page (this stops cross-site scripting, XSS), and the page forbids scripts entirely.
"""
import html
import json
import re
import textwrap
from pathlib import Path

PRIORITIES = ("P1", "P2", "P3", "P4", "P5")
STATUSES = {
    "confirmed": "Confirmed",              # you proved it, by hand, in your lab
    "likely": "Likely applies",            # evidence says yes, but not proven
    "not_applicable": "Does not apply",    # patched, or the broken part is switched off
}
ATTACK = [
    ("T1046", "Network Service Discovery", "The port scan", "Many connection attempts from one address in a short time"),
    ("T1595.002", "Active Scanning: Vulnerability Scanning", "Banner grabbing and version checks", "Repeated bare HEAD / requests"),
    ("T1592.002", "Gather Victim Host Information: Software", "Matching versions to CVEs", "Hard to see: the lookup happens off the network"),
    ("T1190", "Exploit Public-Facing Application", "NOT performed. What an attacker would try next", "Web server and firewall alerts, unexpected crashes"),
]


def esc(value):
    return html.escape(str(value), quote=True)


def finding_key(f):
    return f"{f['ip']}:{f['port']}"


# ---------------------------------------------------------------- human verdicts
def load_notes(path):
    """Read {"ip:port": {"CVE-...": {"status": ..., "evidence": ...}}} and check it."""
    notes = json.loads(Path(path).read_text())
    if not isinstance(notes, dict):
        raise ValueError("notes file must be a JSON object")
    for host, verdicts in notes.items():
        if not isinstance(verdicts, dict):
            raise ValueError(f"notes for {host} must be a JSON object")
        for cve, v in verdicts.items():
            if not isinstance(v, dict) or v.get("status") not in STATUSES or not v.get("evidence"):
                raise ValueError(f"{host} {cve}: needs evidence and a status from {', '.join(STATUSES)}")
    return notes


def apply_notes(findings, notes):
    """Attach verdicts to matching CVEs. Never deletes a CVE: the reader should see both."""
    for f in findings:
        verdicts = notes.get(finding_key(f), {})
        for c in f.get("cves", []):
            if c["id"] in verdicts:
                c["verdict"] = verdicts[c["id"]]
    return findings


# ---------------------------------------------------------------- comparing two scans
def diff_scans(old, new):
    """What changed? Only compares ports that BOTH scans actually knocked on."""
    if old["target"] != new["target"]:
        raise ValueError(f"cannot compare different targets: {old['target']} and {new['target']}")
    if "ports" not in old or "ports" not in new:
        raise ValueError("a scan file does not list its scanned ports; rescan to create a new one")
    shared = set(old["ports"]) & set(new["ports"])
    a = {finding_key(f): f for f in old["findings"] if f["port"] in shared}
    b = {finding_key(f): f for f in new["findings"] if f["port"] in shared}
    out = {"opened": sorted(b.keys() - a.keys()), "closed": sorted(a.keys() - b.keys()),
           "changed": [], "new_cves": [], "gone_cves": [], "priority": []}
    for key in sorted(a.keys() & b.keys()):
        before, after = a[key], b[key]
        names = [f"{f['product'] or 'unknown'} {f['version'] or ''}".strip() for f in (before, after)]
        if names[0] != names[1]:
            out["changed"].append(f"{key}: {names[0]} -> {names[1]}")
        if "cves" not in before or "cves" not in after:
            continue    # one scan never looked CVEs up, so "new" or "gone" would be a lie
        x, y = ({c["id"]: c for c in f["cves"]} for f in (before, after))
        out["new_cves"] += [f"{key} {i}" for i in sorted(y.keys() - x.keys())]
        out["gone_cves"] += [f"{key} {i}" for i in sorted(x.keys() - y.keys())]
        for i in sorted(x.keys() & y.keys()):
            p, q = x[i].get("priority"), y[i].get("priority")
            if p and q and p != q:
                out["priority"].append(f"{key} {i}: {p} -> {q}")
    return out


DIFF_LABELS = [("opened", "Newly open ports"), ("closed", "Ports no longer open"),
               ("changed", "Software changes"), ("new_cves", "New CVEs"),
               ("gone_cves", "CVEs no longer matched"), ("priority", "Priority changes")]


# ---------------------------------------------------------------- the HTML page
CSS = """
:root{--ink:#1c2733;--soft:#5a6875;--line:#d9e0e6;--bg:#f5f7f9;--card:#fff;--accent:#0b5c7a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,sans-serif}
main{max-width:1000px;margin:0 auto;padding:40px 20px}h1{font-size:30px;margin:0 0 4px}
h2{font-size:20px;margin:40px 0 10px}h3{font-size:16px;margin:24px 0 8px}p{max-width:72ch}
.soft{color:var(--soft)}.stats{display:flex;flex-wrap:wrap;gap:12px;margin:24px 0}
.stat{flex:1 1 150px;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px}
.stat b{display:block;font-size:28px;line-height:1.2}.scroll{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:8px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;vertical-align:top;padding:9px 12px;border-bottom:1px solid var(--line)}
tr:last-child td{border-bottom:0}th{color:var(--soft);font-weight:600}td.n{font-variant-numeric:tabular-nums;white-space:nowrap}
a{color:var(--accent);white-space:nowrap}.tag{display:inline-block;border-radius:4px;padding:1px 7px;font-weight:600;font-size:13px;background:#e8edf1;white-space:nowrap}
.P1,.confirmed{background:#a61b1b;color:#fff}.P2,.likely{background:#f6cf9b}.P3{background:#f7ebb0}.not_applicable{background:#cfe8d6}
.note{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 16px}
@media print{body{background:#fff}main{padding:0;max-width:none}tr{break-inside:avoid}}
"""


def _table(headers, rows):
    """rows hold ready-made HTML cells, so callers must esc() every value first."""
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in r) + "</tr>" for r in rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _cve_link(cve_id):
    if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        return f'<a href="https://nvd.nist.gov/vuln/detail/{cve_id}">{cve_id}</a>'
    return esc(cve_id)


def _tag(css, text):
    return f'<span class="tag {esc(css)}">{esc(text)}</span>'


def _cve_row(c):
    known = "Yes" + (", ransomware" if c.get("ransomware") else "") if c.get("kev") else "No"
    verdict = c.get("verdict")
    check = (_tag(verdict["status"], STATUSES[verdict["status"]]) + "<br>" + esc(verdict["evidence"])
             if verdict else '<span class="soft">Not checked yet</span>')
    prio = c.get("priority")
    return [_tag(prio, prio) if prio else esc(c.get("severity") or "?"), _cve_link(c["id"]),
            esc("?" if c.get("cvss") is None else c["cvss"]),
            esc("?" if c.get("epss") is None else ">99%" if c["epss"] > 0.99 else f"{c['epss']:.0%}"),
            known if "kev" in c else "?", esc(textwrap.shorten(c["description"], 180, placeholder=" ...")), check]


def _cve_result(f):
    if f.get("cves_error"):
        return "Lookup failed, so unknown"
    if "cves" not in f:
        return "Not looked up (no version found)"
    return f"{len(f['cves'])} possible" if f["cves"] else "None matched (not proof it is safe)"


def summarize(findings):
    cves = [c for f in findings for c in f.get("cves", [])]
    p1 = [c for c in cves if c.get("priority") == "P1"]
    return {
        "ports": len(findings), "cves": len(cves), "ranked": any("priority" in c for c in cves),
        "crit_high": sum(c.get("severity") in ("CRITICAL", "HIGH") for c in cves),
        "p1": len(p1), "p1_checked": sum("verdict" in c for c in p1),
        "p1_cleared": sum(c.get("verdict", {}).get("status") == "not_applicable" for c in p1),
        "counts": {p: sum(c.get("priority") == p for c in cves) for p in PRIORITIES},
    }


def render_html(scan, diff=None, top=15):
    findings, s = scan["findings"], summarize(scan["findings"])
    stats = [(s["ports"], "open ports"), (s["cves"], "possible CVEs"),
             (s["crit_high"], "rated critical or high")]
    if s["ranked"]:
        stats.append((s["p1"], "ranked P1, check first"))
        if s["p1_checked"]:
            stats.append((s["p1"] - s["p1_cleared"], "P1s left after checking by hand"))
    parts = [f"<h1>VulnScout scan report</h1><p class='soft'>Target {esc(scan['target'])} · "
             f"scanned {esc(scan.get('scanned_at', 'unknown time'))} · {len(scan.get('ports', []))} ports checked</p>",
             "<div class='stats'>" + "".join(f"<div class='stat'><b>{n}</b>{esc(t)}</div>" for n, t in stats) + "</div>"]

    parts.append("<h2>Summary</h2>")
    if s["cves"]:
        text = f"The scan found {s['ports']} open ports. Their software versions match {s['cves']} known CVEs. "
        if s["ranked"]:
            text += f"Ranking by real-world attack data puts {s['p1']} of them at P1. "
        if s["p1_checked"]:
            text += f"{s['p1_checked']} of those were checked by hand, and {s['p1_cleared']} do not apply to this system."
        elif s["p1"]:
            text += "None of the P1s have been checked by hand yet."
    else:
        text = f"The scan found {s['ports']} open ports and matched no CVEs. That is not proof that the target is safe."
    parts.append(f"<p>{esc(text)}</p><p class='note'><b>How to read this:</b> a CVE here means “this version number is on "
                 "the affected list”, not “this was broken into”. Vendors often fix a bug without changing the version "
                 "number, and many bugs need a feature that may be switched off.</p>")
    if s["ranked"]:
        parts.append(_table(["Priority", "CVEs"], [[_tag(p, p), str(s["counts"][p])] for p in PRIORITIES]))

    parts.append("<h2>Open ports</h2>")
    parts.append(_table(["Address", "Service", "Software", "CVEs"],
                        [[esc(finding_key(f)), esc(f["service"]),
                          esc(f"{f['product'] or 'unknown'} {f['version'] or ''}".strip()), esc(_cve_result(f))]
                         for f in findings]) if findings else "<p>No open ports found.</p>")

    for f in findings:
        if not f.get("cves"):
            continue
        # Always show every P1, even when there are more of them than `top`.
        shown = [c for i, c in enumerate(f["cves"]) if i < top or c.get("priority") == "P1" or "verdict" in c]
        parts.append(f"<h2>{esc(f['product'])} {esc(f['version'])} on {esc(finding_key(f))}</h2>"
                     f"<p><b>Recommended fix:</b> update {esc(f['product'])} to a version the vendor still supports. "
                     "If that has to wait, start with P1 items marked confirmed or likely, and switch off features you do not use.</p>")
        parts.append(_table(["Priority", "CVE", "CVSS", "EPSS", "In KEV", "What it is", "Checked by hand"],
                            [_cve_row(c) for c in shown]))
        if len(shown) < len(f["cves"]):
            parts.append(f"<p class='soft'>{len(f['cves']) - len(shown)} lower-ranked CVEs are in the JSON file.</p>")

    if diff is not None:
        parts.append("<h2>Changes since the last scan</h2>")
        rows = [[esc(label), "<br>".join(esc(i) for i in diff[k])] for k, label in DIFF_LABELS if diff[k]]
        parts.append(_table(["Change", "Details"], rows) if rows else "<p>Nothing changed on the ports both scans checked.</p>")

    parts.append("<h2>MITRE ATT&amp;CK mapping</h2>")
    parts.append(_table(["Technique", "Name", "In this scan", "How a defender could notice"],
                        [[esc(x) for x in row] for row in ATTACK]))
    parts.append("<h2>Limits of this scan</h2><p>Only TCP ports were checked, and nothing was exploited. Software that hides "
                 "its version cannot be matched to CVEs. Very new versions may not be in the NVD yet. "
                 "Scores: CVSS is how bad, EPSS is the estimated chance of exploitation in the next 30 days, and KEV means "
                 "CISA has evidence of exploitation in the wild.</p>")
    return ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>VulnScout report</title><style>{CSS}</style></head><body><main>{''.join(parts)}</main></body></html>")
