"""Scope guard: the code version of a pentest permission slip.

ELI5: before we knock on any door, we check the house is on our "allowed" list.
Loopback (127.x) and private lab ranges (10.x, 172.16-31.x, 192.168.x) are allowed.
Anything else must be written in scope.txt (one IP or CIDR per line) — and you must
own it or have written permission.
"""
import ipaddress
import socket
from pathlib import Path

DEFAULT_SCOPE_FILE = Path(__file__).resolve().parent.parent / "scope.txt"


class OutOfScopeError(Exception):
    pass


def load_scope(path=DEFAULT_SCOPE_FILE):
    nets = []
    if Path(path).exists():
        for line in Path(path).read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                nets.append(ipaddress.ip_network(line, strict=False))
    return nets


def resolve_targets(target):
    """Turn '127.0.0.1', 'localhost' or '192.168.1.0/30' into a list of IP strings."""
    try:
        net = ipaddress.ip_network(target, strict=False)
        hosts = list(net.hosts()) or [net.network_address]
        return [str(h) for h in hosts]
    except ValueError:
        return [socket.gethostbyname(target)]  # hostname -> IP


def is_allowed(ip, extra_scope=()):
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback or addr.is_private:
        return True
    return any(addr in net for net in extra_scope)


def check_scope(ips, scope_file=DEFAULT_SCOPE_FILE):
    extra = load_scope(scope_file)
    bad = [ip for ip in ips if not is_allowed(ip, extra)]
    if bad:
        raise OutOfScopeError(
            f"Refusing to scan out-of-scope address(es): {', '.join(bad[:5])}. "
            "Only scan hosts you own or have written permission for; add them to scope.txt."
        )
    return ips
