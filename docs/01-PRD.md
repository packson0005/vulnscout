# PRD — VulnScout: Risk-Prioritized Network Vulnerability Scanner

| Field | Value |
|---|---|
| Owner | You |
| Status | Phase 1 in progress |
| Created | 2026-12-15 |
| Language | Python 3.11+ (standard library first) |

## 1. Problem
Scanners spit out hundreds of "vulnerabilities". Teams can't fix everything, so they need to know **which ones attackers are actually using**. CVSS alone says how *bad* a bug could be, not how *likely* it is to be exploited.

## 2. Solution (one sentence)
VulnScout scans hosts you own, identifies running services and versions, matches them to known CVEs, and ranks findings using **CVSS (severity) + EPSS (exploit probability) + CISA KEV (known exploited in the wild)** — then produces a report a human can act on.

## 3. Users
- **Primary:** you, a student building pentesting skills and a portfolio.
- **Secondary:** small-lab/homelab owners, classmates.

## 4. Goals / Non-goals
**Goals**
- G1. Learn recon → enumeration → vulnerability analysis → reporting by building each stage.
- G2. Produce accurate, prioritized findings against intentionally vulnerable lab targets.
- G3. Ship a clean, tested, documented GitHub repo.

**Non-goals**
- Exploiting anything automatically (VulnScout *finds* and *ranks*; you verify manually).
- Scanning the internet or any host you don't own. Hard-coded scope guard prevents this.
- Replacing Nmap/Nessus. We learn *how* they work.

## 5. Rules of Engagement (non-negotiable)
1. Only scan `127.0.0.1`, private lab networks, or hosts listed in `scope.txt` that you own / have **written** permission for.
2. Unauthorized scanning can violate the U.S. Computer Fraud and Abuse Act (CFAA) and your school's acceptable-use policy. Don't scan the campus network.
3. Lab containers bind to `127.0.0.1` only, so they're never exposed to your Wi-Fi.

## 6. Functional requirements by phase

### Phase 1 — Recon & Enumeration (MVP) ✅ starter code provided
- FR1.1 Accept a target (IP/hostname/CIDR) and port list/range.
- FR1.2 **Scope guard**: refuse public IPs unless in `scope.txt`.
- FR1.3 Multithreaded TCP connect scan with timeout.
- FR1.4 Banner grabbing (passive read + HTTP `HEAD` probe).
- FR1.5 Fingerprint product + version from banners (regex rules).
- FR1.6 Output: pretty table + JSON file.

### Phase 2 — Vulnerability Matching ✅ done 2026-12-15
- FR2.1 Map fingerprint → CPE 2.3 string (e.g. `cpe:2.3:a:vsftpd_project:vsftpd:2.3.4`).
- FR2.2 Query NVD CVE API 2.0 by `cpeName`; respect rate limits (5 req/30 s without key, 50 with key).
- FR2.3 Local cache (SQLite) so repeated scans don't re-query.
- FR2.4 Use `isVulnerable` so only CVEs where the product itself is vulnerable come back (135 → 119 for Apache 2.4.25).

### Phase 3 — Risk Prioritization ✅ done 2026-12-15
- FR3.1 Pull EPSS scores (`api.first.org/data/v1/epss`).
- FR3.2 Pull CISA KEV JSON feed; flag matches.
- FR3.3 Compute a priority (see Risk Matrix in `02-metrics-and-matrices.md`).

### Phase 4 — Reporting ✅ done 2026-12-23
- FR4.1 HTML/Markdown report: executive summary, findings table, remediation advice, ATT&CK mapping.
- FR4.2 Diff two scans ("what changed since last week").
- FR4.3 Record hand-checked verdicts with evidence, and show them beside each CVE.

### Phase 5 — Stretch
- UDP scan for a few services, OS fingerprint hints, web checks (security headers, TLS version), Docker image, GitHub Actions CI.

## 7. Non-functional requirements
- NFR1 Phase 1 uses only the Python standard library (easy install, you understand every line).
- NFR2 1,000 ports on localhost scanned in < 10 s.
- NFR3 Unit tests for every module; tests run offline.
- NFR4 No secrets committed (NVD key via env var `NVD_API_KEY`).

## 8. Architecture
```
 CLI (cli.py)
   │
   ├─► scope.py        ── is this target allowed?
   ├─► scanner.py      ── which ports are open?           (Phase 1)
   ├─► banner.py       ── what does the service say?       (Phase 1)
   ├─► fingerprint.py  ── what product + version is it?    (Phase 1)
   ├─► cve.py          ── which CVEs affect it? (NVD)      (Phase 2)
   ├─► risk.py         ── EPSS + KEV → priority            (Phase 3)
   └─► report.py       ── JSON / table / HTML              (Phase 1 → 4)
```

## 9. Milestones
| Week | Deliverable |
|---|---|
| 1 | Phase 1 understood line-by-line; lab running; first scan of Juice Shop/DVWA |
| 2 | Phase 2 NVD lookup + cache |
| 3 | Phase 3 EPSS/KEV + risk scoring |
| 4 | Phase 4 report; manual verification write-up of top 3 findings; publish to GitHub |

## 10. Risks
| Risk | Mitigation |
|---|---|
| Accidentally scanning someone else | Scope guard + localhost-only lab |
| Version fingerprint wrong → false CVEs | Show confidence; manually verify; compare against `nmap -sV` |
| NVD rate limits / outages | Cache, backoff, optional API key |
| Metasploitable is amd64-only (slow on Apple Silicon Macs) | Run via Docker emulation (`platform: linux/amd64`); slower but works |
