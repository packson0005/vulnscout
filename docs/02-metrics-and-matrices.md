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

### Measured results (lab, 2026-12-26, 9 ports: 445, 3000, 8081, 20021-20023, 20080, 20445, 23306)

Built Nmap 7.993 from source (no `sudo`: compiled with Xcode's existing command-line tools,
installed to `~/.local/nmap-7.993`) since it was not already on the machine, then ran
`nmap -sT -sV --version-intensity 7` against the same ports VulnScout scanned.

| Metric | Target | Result | Verdict |
|---|---|---|---|
| Open-port accuracy | ≥ 98% | **9/9 = 100%** — both tools agree every port is open | ✅ met |
| Service fingerprint accuracy | ≥ 80% | **4/8 = 50%** (excludes port 3000; neither tool names an app with no `Server:` header) | ❌ missed |

Port-by-port fingerprint comparison:

| Port | Real service | Nmap said | VulnScout said |
|---|---|---|---|
| 8081 | Apache 2.4.25 | ✅ Apache httpd 2.4.25 | ✅ apache_http_server 2.4.25 |
| 20021 | vsftpd 2.3.4 | ✅ vsftpd 2.3.4 | ✅ vsftpd 2.3.4 |
| 20022 | OpenSSH 4.7p1 | ✅ OpenSSH 4.7p1 | ✅ openssh 4.7p1 |
| 20080 | Apache 2.2.8 | ✅ Apache httpd 2.2.8 | ✅ apache_http_server 2.2.8 |
| 20023 | Linux telnetd | ✅ telnet | ❌ unknown |
| 445 / 20445 | Samba smbd 3.0.20 | ✅ Samba smbd 3.X-4.X | ❌ unknown (service name only) |
| 23306 | MySQL 5.0.51a | ✅ MySQL 5.0.51a-3ubuntu5 | ❌ unknown |
| 3000 | Juice Shop (silent) | ⚠️ guessed "ppp?" (wrong) | — correctly says nothing |

**Why VulnScout lost 4 of 8:** it only ever sends one passive read plus a single HTTP `HEAD`
probe (see [banner.py](../vulnscout/banner.py)), and only matches banners against a short,
hand-written regex list (see [fingerprint.py](../vulnscout/fingerprint.py)). Nmap ships
hundreds of protocol-specific probes (it speaks SMB's own negotiate handshake, reads
telnet's option-negotiation bytes, and parses MySQL's binary greeting packet even without
the exact plugin-name string VulnScout's regex requires) built from a database refined over
20+ years. One place VulnScout did better: on port 3000, faced with a server that gives no
name at all, Nmap guessed wrong ("ppp?") while VulnScout correctly said nothing — a smaller,
honest tool can beat a bigger one by refusing to bluff.

**Next step:** add an SMB negotiate probe, a telnet-options rule, and a MySQL handshake
parser that doesn't require the auth-plugin name, closing most of this gap. See the Dec 26
entry in [the learning log](06-learning-log.md).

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
