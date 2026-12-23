# VulnScout 🔎

A risk-prioritized network vulnerability scanner, built from scratch in Python to learn pentesting.

> ⚠️ **Only scan systems you own or have written permission to test.** VulnScout refuses public IPs that aren't in `scope.txt`.

## What it does
| Phase | Feature | Status |
|---|---|---|
| 1 | Multithreaded TCP scan, banner grab, service/version fingerprint, CPE, JSON output | ✅ |
| 2 | CVE lookup via NVD API 2.0 + SQLite cache (`--cves`) | ✅ |
| 3 | Risk ranking with CVSS + FIRST EPSS + CISA KEV (`--risk`) | ✅ |
| 4 | HTML report, scan diffing, hand-checked verdicts, MITRE ATT&CK mapping (`--html`, `--diff`, `--notes`) | ✅ |

## Quick start
```bash
git clone https://github.com/packson0005/vulnscout.git && cd vulnscout
python3 -m vulnscout 127.0.0.1                  # top ports
python3 -m vulnscout 127.0.0.1 -p 1-1024        # range
python3 -m vulnscout 127.0.0.1 -p 8081 --cves    # + known CVEs from NVD
python3 -m vulnscout 127.0.0.1 -p 8081 --risk    # + EPSS/KEV fix-first ranking
python3 -m vulnscout 127.0.0.1 -p 3000,8081 --html --notes lab/dvwa-verdicts.json   # report
python3 -m vulnscout 127.0.0.1 -p 3000,8081 --html --diff reports/OLD.json           # what changed
python3 -m unittest -v                          # tests
```
Lab targets: see [docs/04-lab-setup.md](docs/04-lab-setup.md).

## Docs
- [PRD](docs/01-PRD.md)
- [Metrics & matrices (risk matrix, ATT&CK)](docs/02-metrics-and-matrices.md)
- [ELI5 concepts](docs/03-ELI5-concepts.md)
- [Lab setup](docs/04-lab-setup.md)
- [Resources](docs/05-resources.md)
- [Learning log](docs/06-learning-log.md)
- [Exploit write-up: vsftpd 2.3.4 backdoor](docs/07-exploit-vsftpd-backdoor.md)
- [Exploit write-up: Samba username map script injection](docs/08-exploit-samba-usermap.md)
