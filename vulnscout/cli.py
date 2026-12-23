"""Command line entry point: python3 -m vulnscout <target> -p <ports>"""
import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from .banner import grab_banner
from .cve import Cache, NVDClient, NVDError
from .fingerprint import fingerprint
from .report import DIFF_LABELS, apply_notes, diff_scans, load_notes, render_html
from .risk import FeedError, prioritize
from .scanner import parse_ports, scan
from .scope import OutOfScopeError, check_scope, resolve_targets

TOP_PORTS = "21,22,23,25,53,80,110,139,143,443,445,3000,3306,5432,5900,6379,8000,8080,8081,8443"


def run(target, ports, timeout=0.5, workers=200):
    ips = check_scope(resolve_targets(target))
    findings = []
    for ip in ips:
        for port in scan(ip, ports, timeout, workers):
            banner = grab_banner(ip, port)
            findings.append({"ip": ip, "port": port, "banner": banner[:200],
                             **fingerprint(banner, port)})
    return findings


def add_cves(findings, client):
    """Phase 2: attach known CVEs to every finding that has a CPE (one NVD call per unique CPE)."""
    for f in findings:
        if not f.get("cpe"):
            continue
        print(f"[*] Looking up CVEs for {f['product']} {f['version']} ...", file=sys.stderr)
        try:
            f["cves"] = client.lookup(f["cpe"])   # cached, so duplicates are free
        except NVDError as e:
            print(f"[!] {e}", file=sys.stderr)
            f["cves_error"] = str(e)


def print_cves(findings, top=5):
    for f in findings:
        cves = f.get("cves")
        if cves is None:
            continue
        ranked = "priority" in (cves[0] if cves else {})
        key = "priority" if ranked else "severity"
        order = ("P1", "P2", "P3", "P4", "P5") if ranked else ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")
        counts = {}
        for c in cves:
            counts[c.get(key) or "NONE"] = counts.get(c.get(key) or "NONE", 0) + 1
        summary = ", ".join(f"{counts[k]} {k if ranked else k.lower()}" for k in order if k in counts)
        print(f"\n{f['ip']}:{f['port']}  {f['product']} {f['version']}  ->  "
              f"{len(cves)} CVEs ({summary or 'none'})")
        if ranked:
            print(f"   {'PRIO':<5}{'CVSS':<6}{'EPSS':<7}{'KEV':<5}{'CVE':<17}DESCRIPTION")
        for c in cves[:top]:
            score = f"{c['cvss']:.1f}" if c["cvss"] is not None else " ? "
            if ranked:
                epss = f"{c['epss']:.2f}" if c["epss"] is not None else "  -"
                kev = ("YES" + ("*" if c["ransomware"] else "")) if c["kev"] else "-"
                print(f"   {c['priority']:<5}{score:<6}{epss:<7}{kev:<5}{c['id']:<17}{c['description'][:55]}")
            else:
                print(f"   {score}  {c['id']:<16} {c['description'][:70]}")
        if len(cves) > top:
            print(f"   ... {len(cves) - top} more in the JSON report")
        if ranked and any(c["ransomware"] for c in cves[:top]):
            print("   * = CISA says ransomware gangs use this one")


def print_table(findings):
    if not findings:
        print("No open ports found.")
        return
    print(f"{'HOST':<16}{'PORT':<7}{'SERVICE':<12}{'PRODUCT':<20}{'VERSION':<10}CONF")
    print("-" * 72)
    for f in findings:
        print(f"{f['ip']:<16}{f['port']:<7}{f['service']:<12}{(f['product'] or '-'):<20}"
              f"{(f['version'] or '-'):<10}{f['confidence']}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="vulnscout",
                                 description="Scan hosts YOU OWN for open ports and services.")
    ap.add_argument("target", help="IP, hostname or CIDR (e.g. 127.0.0.1)")
    ap.add_argument("-p", "--ports", default=TOP_PORTS, help="e.g. 22,80,1-1024")
    ap.add_argument("-t", "--timeout", type=float, default=0.5)
    ap.add_argument("-w", "--workers", type=int, default=200)
    ap.add_argument("--cves", action="store_true",
                    help="Phase 2: look up known CVEs in NVD (needs internet; set NVD_API_KEY to go faster)")
    ap.add_argument("--risk", action="store_true",
                    help="Phase 3: rank CVEs with EPSS + CISA KEV (implies --cves)")
    ap.add_argument("--html", action="store_true",
                    help="Phase 4: also write an HTML report next to the JSON (implies --risk)")
    ap.add_argument("--diff", metavar="OLD.json", help="Phase 4: show what changed since an earlier scan")
    ap.add_argument("--notes", metavar="FILE", help="Phase 4: JSON file with your hand-checked verdicts")
    ap.add_argument("--top", type=int, default=5, help="CVEs to show per service (default 5)")
    ap.add_argument("-o", "--output", help="JSON output path (default: reports/scan-<time>.json)")
    args = ap.parse_args(argv)
    args.risk = args.risk or args.html

    start = time.perf_counter()
    now = datetime.now(timezone.utc)
    try:
        # Read input files first, so a typo fails now and not after a long scan.
        notes = load_notes(args.notes) if args.notes else {}
        old = json.loads(Path(args.diff).read_text()) if args.diff else None
        ports = parse_ports(args.ports)
        findings = run(args.target, ports, args.timeout, args.workers)
        if args.cves or args.risk:
            add_cves(findings, NVDClient(cache=Cache()))
        if args.risk:
            print("[*] Ranking with EPSS + CISA KEV ...", file=sys.stderr)
            try:
                prioritize(findings)
            except FeedError as e:
                print(f"[!] {e} (showing CVSS-only results)", file=sys.stderr)
        apply_notes(findings, notes)
        scan_data = {"target": args.target, "scanned_at": f"{now:%Y-%m-%d %H:%M} UTC", "ports": ports,
                     "seconds": round(time.perf_counter() - start, 2), "findings": findings}
        diff = diff_scans(old, scan_data) if old else None
    except (OutOfScopeError, ValueError, OSError) as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2

    print_table(findings)
    print_cves(findings, args.top)
    out = Path(args.output) if args.output else (
        Path(__file__).resolve().parent.parent / "reports"
        / f"scan-{now:%Y%m%dT%H%M%SZ}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(scan_data, indent=2))
    if diff is not None:
        print("\nChanges since the last scan:")
        for key, label in DIFF_LABELS:
            for item in diff[key]:
                print(f"   {label}: {item}")
        if not any(diff.values()):
            print("   none")
    print(f"\n[+] {len(findings)} open port(s) in {scan_data['seconds']:.2f}s -> {out}")
    if args.html:
        page = out.with_suffix(".html")
        page.write_text(render_html(scan_data, diff), encoding="utf-8")
        print(f"[+] Report -> {page}")
    return 0
