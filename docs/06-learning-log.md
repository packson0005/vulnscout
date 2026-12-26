# Learning Log

Write 3–5 lines after every session.

## 2026-12-15 — Project kickoff
- Built: Phase 1 skeleton (scope guard, TCP scanner, banner grab, fingerprint, CLI, tests).
- Learned: ports, TCP handshake, open/closed/filtered, banners, CVE/CPE/CVSS/EPSS/KEV.
- Next: read every Phase 1 file line by line, start lab, compare VulnScout vs Nmap.
- Questions I still have:

## 2026-12-15 — First real scan
- Lab up: Juice Shop (127.0.0.1:3000), DVWA (127.0.0.1:8081).
- Scanned ports 1–10000 in ~14 s.
- VulnScout fingerprinted DVWA as **Apache 2.4.25** (old, released 2016/2017, so expect many CVEs in Phase 2).
- Juice Shop sends no `Server:` header, so VulnScout can't name it. Lesson: hiding the version helps defenders, and scanners need more than one way to identify a service.
- Exercises: (1) add a rule for Python's SimpleHTTP; (2) identify Juice Shop from its page `<title>`.

## 2026-12-15 — Phase 2: CVE lookup
- Built `cve.py`: NVD API 2.0 client, rate limiter, retries, CVSS version picker, SQLite cache, pagination.
- DVWA's Apache 2.4.25 -> **119 CVEs** (27 critical, 60 high). Top: CVE-2017-3167 (auth bypass, CVSS 9.8).
- Without `isVulnerable`, NVD returned 135, including bugs in OTHER apps that merely run on Apache (false positives).
- Cache: 2nd scan 1.6 s vs ~11 s.
- Fixed macOS python.org SSL error by loading /etc/ssl/cert.pem — kept certificate verification ON.
- 0 CVEs for a service doesn't prove it's safe: the version may be missing from NVD's CPE dictionary, or brand new.
- Problem for Phase 3: 87 critical/high findings is too many to fix at once. Which ones do attackers actually use? -> EPSS + KEV.
- Get a free NVD API key (https://nvd.nist.gov/developers/request-an-api-key) and `export NVD_API_KEY=...` for 10x faster lookups.

## 2026-12-15 — Phase 3: risk ranking
- Built `risk.py`: EPSS client (batches of 100), CISA KEV download (cached daily), priority matrix P1–P5.
- Apache 2.4.25: 87 critical/high by CVSS -> **8 P1** (91% fewer "fix now" items).
- 3 CVEs are in KEV (being attacked now): CVE-2021-40438 (ransomware use known), CVE-2024-38475, CVE-2019-0211.
- CVE-2017-3167 looked scariest (CVSS 9.8) but EPSS is only 0.20 and it's not in KEV -> P2. CVSS = how bad, not how likely.
- CVE-2019-0211 has a LOWER CVSS (7.8) but is on KEV -> P1. Real attacks beat theoretical scores.
- Within P1, KEV (confirmed) sorts above high EPSS (predicted).

## 2026-12-23 — Phase 4: reporting, and a correction
- Built `report.py`: HTML report, scan comparison, hand-checked verdicts, ATT&CK table.
- **Correction to phases 2 and 3:** those CVE counts are version MATCHES, not proven holes. I looked inside the DVWA container (`apache2ctl -M`, `dpkg -l apache2`, the Debian changelog) and 8 of the 9 P1s do not apply.
  - 7 need Apache modules that are not loaded (mod_proxy, mod_rewrite, mod_lua, mod_session, mod_sed).
  - CVE-2017-9788 was fixed by Debian without changing "2.4.25". So was CVE-2017-3167. This is called **backporting**.
  - CVE-2019-0211 likely applies: right module, no fix listed. Not exploited, so not "confirmed".
- P1 precision on this target: 1 of 9. The goal in the metrics doc is 70%, so this is the scanner's biggest weakness.
- KEV means "exploited at some point, with evidence", not always "right now".
- Feeds move: since 2026-12-15 the totals went from 119 CVEs / 87 critical+high / 8 P1 to 118 / 86 / 9. CVE-2024-38474 joined KEV and became P1.
- If a version is not in NVD's product list, "0 CVEs" means "unknown", not "safe".
- A server's banner is untrusted input. Without escaping, a hostile server could put a script into our report (XSS).

## 2026-12-26 — Comparing VulnScout against Nmap
- Nmap wasn't installed and the official installer needs an admin password typed into a GUI prompt, which no terminal tool (including another AI I asked for a second opinion) can supply. Built Nmap 7.993 from its official source tarball instead, using the Xcode command-line tools already on the Mac: no `sudo`, no password, installed only into `~/.local/nmap-7.993`.
- Ran both tools against the same 9 lab ports. **Open-port detection: 9/9, both agree (100%, beats the 98% goal).**
- **Service fingerprint accuracy: 4/8 correct (50%), below the 80% goal.** Full breakdown in [02-metrics-and-matrices.md](02-metrics-and-matrices.md).
- VulnScout missed telnet, Samba, and old-style MySQL — the same three from the Dec 23 homework list. Now I know exactly why: it only tries one passive read plus one HTTP probe, and its regex rules are narrow. Nmap sends protocol-specific probes (actually speaks SMB, reads telnet's negotiation bytes) built from 20+ years of other people's fingerprints.
- One spot VulnScout won: port 3000 (Juice Shop) sends no name at all. Nmap guessed "ppp?" — wrong. VulnScout correctly said "unknown" instead of bluffing. Worth saying in an interview: a smaller tool that knows what it doesn't know can beat a bigger one that guesses.
- Also learned: `connect_ex`/banner grabbing needs the target fully booted — Docker Desktop had quit between sessions, and the first comparison run showed everything "closed" simply because nothing was listening yet.

## 2026-12-26 (later) — Closing the fingerprint gap
- Fixed all three misses from the Nmap comparison, by actually speaking each protocol instead of just listening harder:
  - **Telnet**: its first bytes are IAC option-negotiation (`0xFF` + a command byte), not text. Taught `banner.py` to recognize that raw pattern before the usual text-decode step mangles it into garbage.
  - **Samba**: it says nothing at all until you speak its language. Wrote a small hand-crafted SMB1 "Negotiate Protocol" + anonymous "Session Setup" request from scratch (pure Python `struct`, no library) — the server's response names its own OS and exact version. Confirmed byte-for-byte against the real lab container before touching any code.
  - **Old MySQL**: the regex required a literal string (`mysql_native_password`) that only newer MySQL versions send. Replaced it with a pattern that reads the version from right after the protocol-version byte — true for every version, old or new.
- Found a sneaky fourth bug while testing: my first Samba fix only tried the new probe on ports 139/445 by name, so it worked on `445` but silently missed our lab's own remapped `20445` — same service, different port number. Lesson: don't gate a protocol probe on "the usual port", because the whole point of testing is catching the unusual case. Fixed by making it a general fallback for any silent port.
- **Result: service fingerprint accuracy went from 50% (4/8) to 100% (8/8)**, beating the 80% goal. Full before/after table in [02-metrics-and-matrices.md](02-metrics-and-matrices.md).
- Bonus: the Samba fix is now more *precise* than Nmap's own default scan. Nmap guesses a fuzzy version range ("3.X-4.X"); reading the real Session Setup response gives the exact string, "Samba 3.0.20-Debian".
- Added 4 new tests (one per fix, plus one for the sneaky port-gating bug) so none of this regresses. 36 tests total, all passing.
