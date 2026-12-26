"""Offline tests: we start our own tiny fake services on localhost and scan them."""
import socket
import threading
import unittest

from vulnscout.banner import grab_banner, probe_samba
from vulnscout.fingerprint import fingerprint
from vulnscout.scanner import check_port, parse_ports, scan
from vulnscout.scope import OutOfScopeError, check_scope, is_allowed


def fake_server(reply, speak_first=True):
    """Start a one-shot TCP server on a random free port; returns the port."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                if not speak_first:
                    conn.recv(1024)
                try:
                    conn.sendall(reply)
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    return port


def free_closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestScope(unittest.TestCase):
    def test_loopback_and_private_allowed(self):
        self.assertTrue(is_allowed("127.0.0.1"))
        self.assertTrue(is_allowed("192.168.1.10"))

    def test_public_refused(self):
        with self.assertRaises(OutOfScopeError):
            check_scope(["8.8.8.8"], scope_file="/nonexistent")


class TestScanner(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(parse_ports("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])
        with self.assertRaises(ValueError):
            parse_ports("70000")

    def test_open_and_closed(self):
        open_port = fake_server(b"hi\r\n")
        closed = free_closed_port()
        self.assertEqual(check_port("127.0.0.1", open_port), "open")
        self.assertEqual(check_port("127.0.0.1", closed), "closed")
        self.assertEqual(scan("127.0.0.1", [open_port, closed]), [open_port])


class TestBannerAndFingerprint(unittest.TestCase):
    def test_ssh_banner(self):
        port = fake_server(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n")
        fp = fingerprint(grab_banner("127.0.0.1", port), port)
        self.assertEqual((fp["service"], fp["product"], fp["version"]), ("ssh", "openssh", "8.9p1"))

    def test_http_banner_needs_probe(self):
        reply = b"HTTP/1.1 200 OK\r\nServer: Apache/2.2.8 (Ubuntu)\r\n\r\n"
        port = fake_server(reply, speak_first=False)
        fp = fingerprint(grab_banner("127.0.0.1", port, timeout=0.5), port)
        self.assertEqual(fp["product"], "apache_http_server")
        self.assertEqual(fp["cpe"], "cpe:2.3:a:apache:http_server:2.2.8:*:*:*:*:*:*:*")

    def test_vsftpd(self):
        fp = fingerprint("220 (vsFTPd 2.3.4)", 21)
        self.assertEqual(fp["cpe"], "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*")

    def test_telnet_negotiation_bytes(self):
        """Telnet sends raw IAC option-negotiation bytes, not readable text."""
        reply = b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27"
        port = fake_server(reply)
        fp = fingerprint(grab_banner("127.0.0.1", port, timeout=0.5), port)
        self.assertEqual(fp["product"], "telnetd")

    def test_old_mysql_handshake_without_auth_plugin_name(self):
        """Pre-5.5 MySQL doesn't send 'mysql_native_password' at all; the
        version must still be read from right after the protocol byte."""
        reply = b">\x00\x00\x00\n5.0.51a-3ubuntu5\x00\x0b\x00\x00\x00abcdefgh\x00,\xaa\x08\x02" + b"\x00" * 13
        port = fake_server(reply)
        fp = fingerprint(grab_banner("127.0.0.1", port, timeout=0.5), port)
        self.assertEqual((fp["product"], fp["version"]), ("mysql", "5.0.51a-3ubuntu5"))

    def test_samba_native_os_probe(self):
        """Samba stays silent until spoken to in its own protocol; we have to
        send a real SMB1 Negotiate + anonymous Session Setup to learn its name."""
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        port = srv.getsockname()[1]
        negotiate_resp = b"\x00\x00\x00\x01\xffSMBr"
        session_resp = (b"\x00\x00\x00\x20\xffSMBs" + b"\x00" * 20
                         + b"Unix\x00Samba 3.0.20-Debian\x00WORKGROUP\x00")

        def serve():
            with srv:
                conn, _ = srv.accept()
                with conn:
                    conn.recv(1024)
                    conn.sendall(negotiate_resp)
                    conn.recv(1024)
                    conn.sendall(session_resp)

        threading.Thread(target=serve, daemon=True).start()
        banner = probe_samba("127.0.0.1", port, timeout=1)
        fp = fingerprint(banner, 445)
        self.assertEqual((fp["product"], fp["version"]), ("samba", "3.0.20-Debian"))

    def test_grab_banner_falls_back_to_samba_probe_on_any_port(self):
        """A real scanner can't assume SMB only ever runs on 139/445 — this
        is what caught VulnScout missing a lab target remapped to a
        non-standard port (see docs/02-metrics-and-matrices.md). grab_banner
        tries passive listen + HTTP HEAD first (both get silently ignored,
        a fresh connection each), then opens one more connection and speaks
        real SMB — that's the one that finally gets an answer."""
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        port = srv.getsockname()[1]
        negotiate_resp = b"\x00\x00\x00\x01\xffSMBr"
        session_resp = (b"\x00\x00\x00\x20\xffSMBs" + b"\x00" * 20
                         + b"Unix\x00Samba 3.0.20-Debian\x00WORKGROUP\x00")

        def serve():
            with srv:
                # Connection 1: grab_banner's passive-listen + HTTP HEAD attempt.
                # A real Samba stays silent through both, so this one ignores everything.
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(1)
                    try:
                        conn.recv(1024)
                    except OSError:
                        pass
                # Connection 2: probe_samba's own Negotiate + Session Setup.
                conn, _ = srv.accept()
                with conn:
                    conn.recv(1024)
                    conn.sendall(negotiate_resp)
                    conn.recv(1024)
                    conn.sendall(session_resp)

        threading.Thread(target=serve, daemon=True).start()
        fp = fingerprint(grab_banner("127.0.0.1", port, timeout=0.5), port)
        self.assertEqual((fp["product"], fp["version"]), ("samba", "3.0.20-Debian"))


if __name__ == "__main__":
    unittest.main()
