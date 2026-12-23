"""TCP connect scanner.

ELI5: for each door (port), try to open it. If it opens -> "open".
We send many "friends" (threads) to knock at the same time so it's fast.

ATT&CK: T1046 Network Service Discovery.
"""
import socket
from concurrent.futures import ThreadPoolExecutor


def parse_ports(spec):
    """'22,80,8000-8005' -> [22, 80, 8000, 8001, ...]"""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Invalid port(s): {bad[:5]}")
    return sorted(ports)


def check_port(ip, port, timeout=0.5):
    """Return 'open', 'closed' or 'filtered' for one port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            # connect_ex returns 0 when the 3-way handshake succeeds (door opened).
            code = s.connect_ex((ip, port))
        except socket.timeout:
            return "filtered"
        except OSError:
            return "filtered"
    if code == 0:
        return "open"
    # ECONNREFUSED: the host answered "go away" (RST packet) -> closed.
    if code in (61, 111, 10061):  # macOS, Linux, Windows codes for "refused"
        return "closed"
    return "filtered"


def scan(ip, ports, timeout=0.5, workers=200):
    """Scan many ports concurrently. Returns sorted list of open ports."""
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda p: (p, check_port(ip, p, timeout)), ports)
        return sorted(p for p, state in results if state == "open")
