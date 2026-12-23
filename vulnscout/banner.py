"""Banner grabbing.

ELI5: once a door is open, listen — many services announce their name.
If they stay quiet, politely ask "who are you?" with an HTTP HEAD request.

ATT&CK: T1595.002 Active Scanning: Vulnerability Scanning.
"""
import socket


def grab_banner(ip, port, timeout=1.5, max_bytes=1024):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            # 1) Passive: SSH, FTP, SMTP, MySQL... talk first.
            try:
                data = s.recv(max_bytes)
                if data:
                    return _clean(data)
            except socket.timeout:
                pass
            # 2) Active: web servers wait for us to speak first.
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
            try:
                return _clean(s.recv(max_bytes))
            except socket.timeout:
                return ""
    except OSError:
        return ""


def _clean(data):
    return data.decode("utf-8", errors="replace").strip()
