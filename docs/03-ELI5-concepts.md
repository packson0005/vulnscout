# Explain Like I'm 5 — Every Concept in This Project

Read this top to bottom once. Come back whenever a word confuses you.

---

### 🏠 IP address
A computer's **house address**. `127.0.0.1` is a special address that always means "my own house" (localhost).

### 🚪 Port
A house has many **doors**, numbered 0–65535. Each door leads to a different room (service).
- Door 22 → SSH room (remote login)
- Door 80 → website room (HTTP)
- Door 443 → secret-handshake website room (HTTPS)
- Door 21 → file-sharing room (FTP)

### 🔍 Port scanning
Walking around the house and **knocking on every door** to see which ones open. Our scanner does a *TCP connect scan*: it tries to fully open each door. If the door opens → **open**. If someone yells "go away" → **closed**. If nothing happens → **filtered** (a guard/firewall is hiding it).

### 🤝 TCP three-way handshake
How two computers say hello:
1. You: "Hi, can we talk?" (**SYN**)
2. Them: "Yes, can we talk?" (**SYN-ACK**)
3. You: "Yes!" (**ACK**)
If step 2 happens, the door is open.

### 🧵 Threads (why our scanner is fast)
Knocking on 1,000 doors one by one is slow. So we send **100 friends** to knock at the same time. Each friend is a *thread*.

### 🏷️ Banner grabbing
After the door opens, many services **say their name first**: "Hi, I'm OpenSSH version 8.9!" Writing that down is banner grabbing. For websites we politely ask "Who are you?" (an HTTP `HEAD` request) and read the `Server:` answer.

### 🧬 Fingerprinting
Turning the messy banner text into clean facts: *product = OpenSSH, version = 8.9*.

### 🐛 Vulnerability
A **broken lock** on a door. Someone can get in when they shouldn't.

### 🆔 CVE (Common Vulnerabilities and Exposures)
Every known broken lock gets a **name tag**, like `CVE-2011-2523` (a backdoor in vsFTPd 2.3.4). Everyone in the world uses the same name tag so we can talk about the same bug.

### 📇 CPE (Common Platform Enumeration)
A **standard way to spell a product's name** so computers can look it up: `cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*`. Product ↔ CPE ↔ CVEs.

### 📚 NVD (National Vulnerability Database)
The U.S. government's **giant library** of every CVE, with details and scores. It has a free API (a way for programs to ask questions).

### 🌡️ CVSS (0–10)
**"How bad would it be?"** A 10 means "the whole house burns down"; a 2 means "someone could peek through a window".

### 🎲 EPSS (0–1)
**"How likely is a bad guy to actually try this soon?"** 0.97 means "almost certainly"; 0.001 means "basically nobody bothers". Made by FIRST.org, updated daily.

### 🚨 CISA KEV
A list from the U.S. cybersecurity agency of locks that **bad guys are breaking right now**. If a bug is on KEV, fix it first. Always.

### 🎯 Prioritization
You have 200 broken locks and 1 hour. Fix the ones bad guys are actually using (KEV, high EPSS) before the scary-sounding but ignored ones.

### 🗺️ MITRE ATT&CK
A giant **sticker chart of every trick attackers use**, organized by goal (get in, stay in, steal stuff). Our scanner does the "look around" tricks (T1046, T1595).

### 🧪 Pentest (penetration test)
Being **hired** to break into a house so the owner can fix the locks. Key word: *hired*. Permission = pentest. No permission = crime.

### 📜 Scope / Rules of Engagement
The **permission slip**: which houses, which doors, what times, what you're allowed to do. VulnScout enforces scope in code (`scope.py`).

### 🐳 Docker
A **lunchbox for software**. Each vulnerable app comes in its own box, you open it, practice, close it — nothing spills onto your Mac.

### 🛡️ Firewall
A **guard** standing in front of doors deciding who gets through.

---

## The pentest flow (the story our tool follows)
1. **Recon** — find the houses (IP addresses).
2. **Scanning** — knock on doors (ports).
3. **Enumeration** — ask who's inside (banners, versions).
4. **Vulnerability analysis** — check the locks against the library (CVE lookup).
5. **Exploitation** — (manual, in your lab only) prove a lock is broken.
6. **Reporting** — tell the owner what's broken and what to fix first.

VulnScout automates 1–4 and 6. You do 5 by hand to learn.
