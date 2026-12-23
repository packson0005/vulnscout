# Vital Resources

## Data sources VulnScout uses
| Resource | What it gives you | Link |
|---|---|---|
| NVD CVE API 2.0 | CVE details + CVSS; query by `cpeName`. 5 req/30 s without key, 50 with free key (send key in `apiKey` header) | https://nvd.nist.gov/developers/vulnerabilities · key: https://nvd.nist.gov/developers/request-an-api-key |
| FIRST EPSS API | Exploit probability per CVE: `https://api.first.org/data/v1/epss?cve=CVE-...` (comma-separate many) | https://www.first.org/epss/api |
| CISA KEV feed | JSON of actively exploited CVEs | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json · mirror: https://github.com/cisagov/kev-data |
| MITRE ATT&CK | Attacker technique matrix | https://attack.mitre.org |
| CVSS spec | How scores are calculated | https://www.first.org/cvss/ |

## Practice targets (only hack these)
| Target | Type | Notes |
|---|---|---|
| OWASP Juice Shop | Modern web app, 100+ challenges | Docker image `bkimminich/juice-shop` — in our lab |
| DVWA | Classic OWASP Top 10 | Docker image `vulnerables/web-dvwa` — in our lab |
| Metasploitable 2 | Whole vulnerable Linux box (FTP, SSH, Samba, etc.) | Best target for VulnScout; amd64 only |
| VulnHub | Downloadable vulnerable VMs | Start with "Basic Pentesting: 1" or "DC-1" |

## Learning platforms
| Platform | Best for | Cost |
|---|---|---|
| TryHackMe | Guided beginner paths ("Pre Security", "Jr Penetration Tester") | Free tier + ~$10–14/mo |
| PortSwigger Web Security Academy | Best free web-hacking course on Earth | Free |
| Hack The Box (Academy + Labs) | Intermediate boxes, realistic | Free tier + paid |
| OverTheWire (Bandit) | Linux command line through games | Free |
| picoCTF | Beginner CTFs | Free |

## Tools to install & learn (alongside building yours)
- **Nmap** — the gold-standard scanner; compare it against VulnScout. Download from https://nmap.org/download.
- **Wireshark** — watch your scanner's packets on the wire.
- **Burp Suite Community** — intercept web traffic for Juice Shop/DVWA.
- **Metasploit** (inside a Kali VM/container) — for manual exploitation step.

## Reading
- *The Web Application Hacker's Handbook* (Stuttard & Pinto) — classic.
- *Black Hat Python*, 2nd ed. (Seitz & Arnold) — building tools like this one in Python.
- *Penetration Testing* (Georgia Weidman) — beginner-friendly methodology.
- PTES (Penetration Testing Execution Standard): http://www.pentest-standard.org
- OWASP Top 10: https://owasp.org/Top10/

## Certifications this project prepares you for
CompTIA Security+ → CompTIA PenTest+ / eJPT (INE) → OSCP (OffSec) later.
