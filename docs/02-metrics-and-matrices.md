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

| Metric | Target | First run | After fixing 3 fingerprint gaps |
|---|---|---|---|
| Open-port accuracy | ≥ 98% | **9/9 = 100%** ✅ | **9/9 = 100%** ✅ |
| Service fingerprint accuracy | ≥ 80% | **4/8 = 50%** ❌ | **8/8 = 100%** ✅ |

Port-by-port fingerprint comparison, final:

| Port | Real service | Nmap said | VulnScout said |
|---|---|---|---|
| 8081 | Apache 2.4.25 | ✅ Apache httpd 2.4.25 | ✅ apache_http_server 2.4.25 |
| 20021 | vsftpd 2.3.4 | ✅ vsftpd 2.3.4 | ✅ vsftpd 2.3.4 |
| 20022 | OpenSSH 4.7p1 | ✅ OpenSSH 4.7p1 | ✅ openssh 4.7p1 |
| 20080 | Apache 2.2.8 | ✅ Apache httpd 2.2.8 | ✅ apache_http_server 2.2.8 |
| 20023 | Linux telnetd | ✅ telnet | ✅ telnetd |
| 445 / 20445 | Samba smbd 3.0.20 | ✅ Samba smbd 3.X-4.X (fuzzy range) | ✅ **samba 3.0.20-Debian (exact)** |
| 23306 | MySQL 5.0.51a | ✅ MySQL 5.0.51a-3ubuntu5 | ✅ mysql 5.0.51a-3ubuntu5 |
| 3000 | Juice Shop (silent) | ⚠️ guessed "ppp?" (wrong) | — correctly says nothing |

**What VulnScout missed and how it was fixed** (see the Dec 26 entries in
[the learning log](06-learning-log.md)):
- **Telnet** sends raw option-negotiation bytes (`0xFF` + a command byte), not readable
  text, so the old regex rules never matched. Fix: [banner.py](../vulnscout/banner.py)
  now recognizes that byte pattern and tags it before the usual text-decode step mangles it.
- **Samba** stays completely silent until spoken to in its own binary protocol — it never
  sends an HTTP response either, so the old HTTP-HEAD fallback got nothing back. Fix: a
  hand-built SMB1 Negotiate + anonymous Session Setup request (pure Python, no library),
  which makes the server name its own OS and version in the response. This is also the one
  place VulnScout now **beats Nmap on precision** — Nmap's default scan only narrows Samba
  to "3.X-4.X", while reading the Session Setup response directly gives the exact
  `3.0.20-Debian`.
- **Old-style MySQL** (pre-5.5, no auth-plugin-name field) didn't match the old regex, which
  required seeing the literal text `mysql_native_password`. Fix: a more general pattern that
  reads the version string from right after the handshake's protocol-version byte — true for
  every MySQL/MariaDB release, not just newer ones.
- A fourth bug surfaced while fixing Samba: the Samba probe was only ever tried on the
  literal ports 139/445, so it missed our lab's own non-standard mapping (`20445`). Fixed by
  making it a general last-resort probe for *any* silent port, not a port-number special case
  — which also makes it correct against a real-world target that moved Samba off its usual
  port.

One place VulnScout still wins on honesty: on port 3000, faced with a server that gives no
name at all, Nmap guessed wrong ("ppp?") while VulnScout correctly said nothing — a smaller,
honest tool can beat a bigger one by refusing to bluff.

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
