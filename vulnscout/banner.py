"""Banner grabbing.

ELI5: once a door is open, listen — many services announce their name.
If they stay quiet, politely ask "who are you?" with an HTTP HEAD request.
A few services (telnet, Samba) don't "talk" in plain text, so there are
two more polite questions just for them, below.

ATT&CK: T1595.002 Active Scanning: Vulnerability Scanning.
"""
import socket
import struct

# Telnet servers open with option-negotiation bytes, not a text banner:
# IAC (0xFF) + one of WILL/WONT/DO/DONT (0xFB-0xFE) + an option number.
TELNET_IAC = 0xFF
TELNET_NEGOTIATION_COMMANDS = {0xFB, 0xFC, 0xFD, 0xFE}


def grab_banner(ip, port, timeout=1.5, max_bytes=1024):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            # 1) Passive: SSH, FTP, SMTP, MySQL, telnet... talk first.
            try:
                data = s.recv(max_bytes)
                if data:
                    return _clean(data)
            except socket.timeout:
                pass
            # 2) Active: web servers wait for us to speak first.
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
            try:
                data = s.recv(max_bytes)
                if data:
                    return _clean(data)
            except socket.timeout:
                pass
    except OSError:
        return ""
    # 3) Still nothing? Try the one protocol that stays silent even to a
    # plain HTTP question: SMB. Real deployments move it off 139/445
    # sometimes too, so this runs for ANY silent port, not just the usual
    # ones — it's cheap and harmless to ask.
    return probe_samba(ip, port, timeout)


def _clean(data):
    if len(data) >= 2 and data[0] == TELNET_IAC and data[1] in TELNET_NEGOTIATION_COMMANDS:
        return "TELNET-IAC-NEGOTIATION " + data.decode("utf-8", errors="replace").strip()
    return data.decode("utf-8", errors="replace").strip()


def _nbt_wrap(payload):
    """Direct-TCP SMB framing: 1 zero byte + 3-byte big-endian length."""
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def _smb_header(cmd, mid):
    return (b"\xffSMB" + bytes([cmd])
            + b"\x00\x00\x00\x00"        # status
            + b"\x00"                     # flags
            + struct.pack("<H", 0x0000)   # flags2: no unicode, no extended security
            + struct.pack("<H", 0)        # PIDHigh
            + b"\x00" * 8                  # signature
            + b"\x00\x00"                  # reserved
            + struct.pack("<H", 0)        # TID
            + struct.pack("<H", 1234)     # PIDLow
            + struct.pack("<H", 0)        # UID
            + struct.pack("<H", mid))


def probe_samba(ip, port, timeout=1.5):
    """Ask SMB the old-fashioned way: Negotiate, then an anonymous Session
    Setup. A pre-extended-security server echoes its own OS name back
    (e.g. "Unix" / "Samba 3.0.20-Debian") right in the response bytes.

    ELI5: this is like asking "what dialect do you speak?" and then
    "who am I talking to?" without needing a username or password.
    """
    dialects = b"\x02NT LM 0.12\x00"
    negotiate = _smb_header(0x72, mid=1) + bytes([0]) + struct.pack("<H", len(dialects)) + dialects

    native_os, native_lanman, account, domain = b"Unix\x00", b"VulnScout\x00", b"\x00", b"\x00"
    data = account + domain + native_os + native_lanman
    params = (bytes([0xFF, 0x00]) + struct.pack("<H", 0)   # AndXCommand, reserved, AndXOffset
              + struct.pack("<H", 4356) + struct.pack("<H", 2) + struct.pack("<H", 1)
              + struct.pack("<I", 0)                         # SessionKey
              + struct.pack("<H", 0) + struct.pack("<H", 0)  # OEM/Unicode password len (anonymous)
              + b"\x00\x00\x00\x00" + struct.pack("<I", 0x50))
    session_setup = _smb_header(0x73, mid=2) + bytes([13]) + params + struct.pack("<H", len(data)) + data

    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(_nbt_wrap(negotiate))
            if not s.recv(4096):
                return ""
            s.sendall(_nbt_wrap(session_setup))
            resp = s.recv(4096)
    except (OSError, socket.timeout):
        return ""
    return _clean(resp)
