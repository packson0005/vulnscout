"""Phase 4 tests — offline. Includes a hostile server that tries to attack our own report."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from vulnscout.cli import main
from vulnscout.report import apply_notes, diff_scans, load_notes, render_html, summarize


def cve(id="CVE-2020-1234", prio="P1", **extra):
    return {"id": id, "cvss": 9.8, "severity": "CRITICAL", "description": "a bug", "epss": 0.9,
            "kev": False, "ransomware": False, "priority": prio, **extra}


def scan(*findings, ports=(80, 81)):
    return {"target": "127.0.0.1", "ports": list(ports), "findings": list(findings)}


def finding(port=80, version="1.0", **extra):
    return {"ip": "127.0.0.1", "port": port, "service": "http", "product": "nginx", "version": version, **extra}


class TestHTML(unittest.TestCase):
    def test_hostile_text_cannot_become_html(self):
        evil = "<script>alert(1)</script>"
        f = finding(version=evil, cves=[cve(id=evil, description=evil,
                    verdict={"status": "likely", "evidence": evil})])
        f["product"] = f["service"] = evil
        page = render_html({**scan(f), "target": evil})
        self.assertNotIn("<script", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("default-src 'none'", page)

    def test_all_p1s_shown_even_past_top(self):
        cves = [cve(id=f"CVE-2020-{1000 + i}") for i in range(5)]
        page = render_html(scan(finding(cves=cves)), top=2)
        self.assertTrue(all(c["id"] in page for c in cves))

    def test_unranked_empty_and_failed_scans_render(self):
        plain = {"id": "CVE-2020-1234", "cvss": None, "severity": None, "description": ""}
        render_html(scan(finding(cves=[plain])))
        self.assertIn("No open ports", render_html(scan()))
        self.assertIn("not proof", render_html(scan(finding(cves=[]))))
        self.assertIn("Lookup failed", render_html(scan(finding(cves_error="down"))))


class TestNotes(unittest.TestCase):
    def test_verdict_applies_only_to_its_host_and_port(self):
        fs = [finding(80, cves=[cve()]), finding(81, cves=[cve()])]
        apply_notes(fs, {"127.0.0.1:80": {"CVE-2020-1234": {"status": "not_applicable", "evidence": "off"}}})
        s = summarize(fs)
        self.assertEqual((s["p1"], s["p1_checked"], s["p1_cleared"]), (2, 1, 1))

    def test_verdict_without_evidence_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "n.json"
            p.write_text(json.dumps({"127.0.0.1:80": {"CVE-2020-1234": {"status": "confirmed"}}}))
            with self.assertRaises(ValueError):
                load_notes(p)


class TestDiff(unittest.TestCase):
    def test_changes_found(self):
        old = scan(finding(80, cves=[cve("CVE-2020-1111"), cve("CVE-2020-2222", "P3")]))
        new = scan(finding(80, "2.0", cves=[cve("CVE-2020-2222", "P1"), cve("CVE-2020-3333")]), finding(81))
        d = diff_scans(old, new)
        self.assertEqual(d["opened"], ["127.0.0.1:81"])
        self.assertEqual(d["changed"], ["127.0.0.1:80: nginx 1.0 -> nginx 2.0"])
        self.assertEqual(d["new_cves"], ["127.0.0.1:80 CVE-2020-3333"])
        self.assertEqual(d["gone_cves"], ["127.0.0.1:80 CVE-2020-1111"])
        self.assertEqual(d["priority"], ["127.0.0.1:80 CVE-2020-2222: P3 -> P1"])
        self.assertEqual(diff_scans(new, old)["closed"], ["127.0.0.1:81"])

    def test_no_false_changes(self):
        old = scan(finding(80), finding(81))
        self.assertEqual(diff_scans(old, scan(finding(80), ports=[80]))["closed"], [])   # 81 never scanned
        self.assertEqual(diff_scans(old, scan(finding(80, cves=[cve()]), finding(81)))["new_cves"], [])
        self.assertFalse(any(diff_scans(old, copy.deepcopy(old)).values()))

    def test_different_targets_refused(self):
        with self.assertRaises(ValueError):
            diff_scans(scan(), {**scan(), "target": "10.0.0.1"})


class TestCLI(unittest.TestCase):
    def test_missing_input_file_is_a_clean_error(self):
        self.assertEqual(main(["127.0.0.1", "-p", "1", "--diff", "/nonexistent.json"]), 2)


if __name__ == "__main__":
    unittest.main()
