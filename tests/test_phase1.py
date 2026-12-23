"""Offline tests: we start our own tiny fake services on localhost and scan them."""
import socket
import threading
import unittest

from vulnscout.banner import grab_banner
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


if __name__ == "__main__":
    unittest.main()
