# Metrics & Matrices

## 1. Success metrics (how we know the project is good)

| Metric | Target | How to measure |
|---|---|---|
| Open-port accuracy vs Nmap | ≥ 98% match | Scan the same lab target with both; compare lists |
| Service fingerprint accuracy | ≥ 80% of open ports get correct product | Compare against `nmap -sV` |
| Scan speed | 1,000 localhost ports < 10 s | `time python -m vulnscout ...` |
| CVE match precision | ≥ 70% of reported CVEs truly apply | Manually verify top 10 |
| Triage reduction | Show how many "Critical/High CVSS" drop to lower priority once EPSS/KEV are applied | Count before vs after Phase 3 |
| Test coverage | Every module has tests; all pass offline | `python -m unittest` |
| Documentation | A stranger can install + run in < 5 min | Ask a classmate |

## 2. Risk prioritization matrix (Phase 3)

Three signals:
- **CVSS** (0–10): *how bad if it happens.*
- **EPSS** (0–1): *probability someone exploits it in the next 30 days.*
- **KEV**: *CISA has confirmed attackers are already using it.*

| | EPSS < 0.1 (unlikely) | EPSS 0.1–0.5 | EPSS > 0.5 (likely) |
|---|---|---|---|
| **In KEV** | P1 – Fix now | P1 – Fix now | P1 – Fix now |
| **CVSS ≥ 9.0** | P3 | P2 | P1 |
| **CVSS 7.0–8.9** | P4 | P3 | P2 |
| **CVSS 4.0–6.9** | P4 | P4 | P3 |
| **CVSS < 4.0** | P5 (info) | P5 | P4 |

Rule: **KEV beats everything.** Then high EPSS pulls priority up.

## 3. MITRE ATT&CK mapping (what each part of VulnScout simulates)

ATT&CK is a big public matrix of attacker behaviors. Mapping your tool to it shows you think like a defender *and* an attacker.

| VulnScout feature | ATT&CK Tactic | Technique |
|---|---|---|
| Port scan | Reconnaissance / Discovery | **T1595.001** Active Scanning: Scanning IP Blocks; **T1046** Network Service Discovery |
| Banner grabbing / fingerprint | Reconnaissance | **T1595.002** Active Scanning: Vulnerability Scanning |
| CVE lookup | Reconnaissance | **T1592.002** Gather Victim Host Info: Software |
| (Manual follow-up) exploiting a public service | Initial Access | **T1190** Exploit Public-Facing Application |
| (Manual) default/weak credentials on FTP/SSH | Initial Access / Credential Access | **T1078** Valid Accounts; **T1110** Brute Force |

Defender view: each row is something a blue team should be able to *detect* (e.g., many connection attempts from one IP = T1046).

## 4. Skills matrix (track your growth)

Rate yourself 0–3 now, then again after each phase.

| Skill | Start | P1 | P2 | P3 | P4 |
|---|---|---|---|---|---|
| TCP/IP & ports | | | | | |
| Sockets in Python | | | | | |
| Concurrency (threads) | | | | | |
| Nmap usage | | | | | |
| CVE / CPE / CVSS | | | | | |
| REST APIs & rate limits | | | | | |
| EPSS / KEV prioritization | | | | | |
| Docker | | | | | |
| Report writing | | | | | |
| MITRE ATT&CK | | | | | |
