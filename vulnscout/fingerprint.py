"""Fingerprinting: messy banner text -> (product, version).

ELI5: the service said "220 (vsFTPd 2.3.4)". We read that and write down
product = vsftpd, version = 2.3.4. Those two facts let us look up CVEs later.

Each rule: (regex, product name, CPE vendor:product) — the CPE part is used in Phase 2.
"""
import re

RULES = [
    (r"OpenSSH[_-]([\w.]+)", "openssh", "openbsd:openssh"),
    (r"vsFTPd ([\d.]+)", "vsftpd", "vsftpd_project:vsftpd"),
    (r"ProFTPD ([\d.]+)", "proftpd", "proftpd:proftpd"),
    (r"Server: Apache/([\d.]+)", "apache_http_server", "apache:http_server"),
    (r"Server: nginx/([\d.]+)", "nginx", "f5:nginx"),
    (r"Server: Microsoft-IIS/([\d.]+)", "iis", "microsoft:internet_information_services"),
    # The MySQL handshake's protocol-version byte (0x0a) decodes as a literal
    # newline, immediately followed by the version string and a null byte —
    # true for every MySQL/MariaDB release, old or new, with or without an
    # auth-plugin name.
    (r"\n(\d+\.\d+\.\d+[\w.-]*)\x00", "mysql", "oracle:mysql"),
    (r"Postfix", "postfix", "postfix:postfix"),
    (r"Samba (\d+[\d.]*[\w.-]*)", "samba", "samba:samba"),
    (r"^TELNET-IAC-NEGOTIATION", "telnetd", None),
]

COMMON_PORTS = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
                110: "pop3", 139: "smb", 143: "imap", 443: "https", 445: "smb",
                3000: "http", 3306: "mysql", 5432: "postgresql", 5900: "vnc",
                6379: "redis", 8080: "http-alt", 8081: "http-alt"}


def fingerprint(banner, port=None):
    result = {"service": COMMON_PORTS.get(port, "unknown"), "product": None,
              "version": None, "cpe": None, "confidence": "low"}
    if banner.startswith("HTTP/"):
        result["service"] = "http"
    elif banner.startswith("SSH-"):
        result["service"] = "ssh"
    for pattern, product, cpe_vp in RULES:
        m = re.search(pattern, banner, re.IGNORECASE | re.DOTALL)
        if m:
            version = m.group(1) if m.groups() else None
            result.update(product=product, version=version, confidence="high" if version else "medium")
            if version:
                result["cpe"] = f"cpe:2.3:a:{cpe_vp}:{version}:*:*:*:*:*:*:*"
            break
    return result
