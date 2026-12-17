"""Offline regression tests using synthetic, non-production security fixtures."""

import hashlib
import http.server
import io
import json
import os
import re
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

# Prevent app import from initializing a local database or connecting to a real one.
os.environ["DATABASE_URL"] = "postgresql://test-placeholder/never-connect"

from detectors import (  # noqa: E402
    analyze_file,
    analyze_ip,
    analyze_logs,
    analyze_nessus_report,
    analyze_url,
    calculate_cvss31_base_score,
    cvss_severity,
)
import site_inspector  # noqa: E402
from site_inspector import _PageFacts, _validate_public_url  # noqa: E402
import app as app_module  # noqa: E402

ROOT = Path(__file__).resolve().parent
DATASETS = ROOT / "datasets"
AGENT_DIR = str(ROOT.parent / "agent")
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)
try:
    import linux_agent  # noqa: E402
except ImportError:
    linux_agent = None
try:
    import pwd  # noqa: F401,E402
except ImportError:
    sys.modules["pwd"] = SimpleNamespace(getpwnam=lambda _name: SimpleNamespace(pw_dir="/tmp", pw_uid=0))
import macos_agent  # noqa: E402


class AnalyzerDatasetTests(unittest.TestCase):
    def test_ip_classification_and_invalid_input(self):
        self.assertEqual(analyze_ip("192.168.1.20")["facts"]["Globally routable"], "No")
        self.assertEqual(analyze_ip("8.8.8.8")["facts"]["Threat reputation"], "Not queried — no threat-intelligence provider is connected.")
        with self.assertRaises(ValueError):
            analyze_ip("999.1.1.1")

    def test_url_structure_and_ssrf_input_validation(self):
        self.assertEqual(analyze_url("https://example.test")["risk"], "Normal")
        self.assertEqual(analyze_url("http://192.0.2.1")["risk"], "Low")
        for value in ("http://user:pass@example.test", "file:///etc/passwd"):
            with self.subTest(url=value), self.assertRaises(ValueError):
                _validate_public_url(value)
        for host in ("localhost", "127.0.0.1"):
            address = "127.0.0.1"
            with patch.object(site_inspector.socket, "getaddrinfo", return_value=[(2, 1, 6, "", (address, 80))]):
                with self.subTest(host=host), self.assertRaises(ValueError):
                    site_inspector._resolve_public(host, 80)

    def test_cvss_vector_scores_and_severity_bands(self):
        self.assertEqual(calculate_cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(cvss_severity(10.0), "Critical")
        self.assertEqual(cvss_severity(8.0), "High")
        self.assertEqual(cvss_severity(5.4), "Medium")
        self.assertEqual(cvss_severity(2.0), "Low")
        self.assertIsNone(calculate_cvss31_base_score("CVSS:3.1/AV:N/AC:L"))

    def test_mixed_security_log_fixture_extracts_fields_and_attack_candidates(self):
        source = (DATASETS / "mixed-security.log").read_text(encoding="utf-8")
        result = analyze_logs(source)
        enriched = app_module.enrich_log_mitre_attack(result)
        self.assertEqual(result["line_count"], 10)
        self.assertEqual(result["counts"]["authentication_failures"], 6)
        self.assertEqual(result["counts"]["successful_logins"], 1)
        self.assertEqual(result["log_events"][0]["source_ip"], "198.51.100.25")
        self.assertEqual(result["log_events"][0]["destination_port"], "3389")
        self.assertEqual(result["log_events"][0]["protocol"], "TCP")
        self.assertNotIn("EXAMPLE_REDACT_ME", " ".join(event["line_excerpt"] for event in result["log_events"]))
        mappings = {mapping["id"] for event in result["log_events"] for mapping in event.get("mitre_attack", [])}
        self.assertTrue({"T1110.001", "T1078", "T1685.005", "T1053.005"}.issubset(mappings))
        self.assertGreater(enriched["mitre_attack_mapping_count"], 0)

    def test_nessus_xml_fixture_preserves_source_scores_and_severity(self):
        content = (DATASETS / "nessus-fixture.nessus").read_bytes()
        result = analyze_nessus_report(content)
        self.assertEqual(result["counts"]["Critical"], 1)
        self.assertEqual(result["counts"]["Info"], 1)
        self.assertEqual(result["nessus_findings"][0]["cves"], ["CVE-2021-44228"])
        self.assertEqual(result["nessus_findings"][0]["cvss3_score_calculated"], "10.0")
        with self.assertRaises(ValueError):
            analyze_nessus_report(b"<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><NessusClientData_v2>&e;</NessusClientData_v2>")

    def test_file_review_benign_pdf_suspicious_marker_and_archive_traversal(self):
        benign = analyze_file("sample.pdf", b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF")
        self.assertEqual(benign["file_type"], "PDF document")
        self.assertNotEqual(benign["risk"], "Critical")
        review_pdf = analyze_file("review.pdf", b"%PDF-1.4\n/OpenAction /JavaScript\n%%EOF")
        self.assertTrue(any("OpenAction" in finding["name"] or "JavaScript" in finding["name"] for finding in review_pdf["findings"]))
        archive_buffer = io.BytesIO()
        with zipfile.ZipFile(archive_buffer, "w") as archive:
            archive.writestr("../outside.txt", "fixture content")
        archive_result = analyze_file("fixture.zip", archive_buffer.getvalue())
        self.assertTrue(any(finding["name"] == "Unsafe archive paths" for finding in archive_result["findings"]))

    def test_vendor_verdicts_remain_separate_from_local_file_indicators(self):
        result = analyze_file("sample.pdf", b"%PDF-1.4\n%%EOF")
        app_module.apply_file_virustotal_result(result, {
            "status": "Report found",
            "stats": {"malicious": 2, "suspicious": 1, "harmless": 40, "undetected": 20},
        })
        self.assertEqual(result["risk"], "High")
        self.assertIn("CyberShield multi-engine results", result["facts"])
        self.assertIn("Local antivirus was not run", result["facts"]["Antivirus / file reputation"])

        clean_result = analyze_file("sample.pdf", b"%PDF-1.4\n%%EOF")
        app_module.apply_file_virustotal_result(clean_result, {
            "status": "Report found",
            "stats": {"malicious": 0, "suspicious": 0, "harmless": 40, "undetected": 20},
        })
        self.assertIn("does not guarantee safety", clean_result["summary"])

    def test_public_page_parser_collects_social_links_without_fetching(self):
        parser = _PageFacts("https://example.test")
        parser.feed('<html lang="en"><head><title>Fixture</title><meta name="description" content="Synthetic page"></head><body><a href="https://www.linkedin.com/company/example">Profile</a></body></html>')
        self.assertEqual(parser.title, "Fixture")
        self.assertEqual(parser.language, "en")
        self.assertEqual(parser.social_links[0]["platform"], "LinkedIn")

    def test_linux_agent_parses_journal_and_every_configured_audit_record_type(self):
        self.assertIsNotNone(linux_agent, "Linux agent module should import for platform independent parsing checks")
        records = [json.loads(line) for line in (DATASETS / "linux-agent-journal.jsonl").read_text(encoding="utf-8").splitlines()]
        events = [linux_agent.make_event(record) for record in records]
        self.assertEqual([event["event_id"] for event in events], [1002, 1001, 1004])
        self.assertEqual(events[0]["source_ip"], "198.51.100.25")
        self.assertEqual(events[0]["source_port"], 5522)
        self.assertEqual(events[1]["source_ip"], "203.0.113.44")
        for event_name, event_id in linux_agent.AUDIT_TYPE_IDS.items():
            line = f"type={event_name} msg=audit(1797156000.123:12345): addr=198.51.100.25"
            with self.subTest(event_name=event_name):
                parsed = linux_agent.make_audit_event(line)
                self.assertIsNotNone(parsed)
                self.assertEqual(parsed["event_id"], event_id)

    def test_macos_agent_parses_unified_log_and_raw_openbsm(self):
        records = [json.loads(line) for line in (DATASETS / "macos-unified-agent.jsonl").read_text(encoding="utf-8").splitlines()]
        events = [macos_agent.make_event(record) for record in records]
        self.assertEqual([event["event_id"] for event in events], [1002, 1001, 1004])
        self.assertEqual(events[0]["source_ip"], "198.51.100.25")
        self.assertEqual(events[1]["source_port"], 44322)
        raw_header = (DATASETS / "macos-openbsm-header.csv").read_text(encoding="utf-8").strip()
        parsed = macos_agent.parse_bsm_line(raw_header, {6152: "AUE_login"})
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["event_id"], 6152)
        self.assertEqual(parsed["event_name"], "AUE_login")
        self.assertIsNone(macos_agent.parse_bsm_line("malformed,record", {}))

    def test_macos_collection_captures_sshd_variants_and_uses_checkpoint(self):
        checkpoint = "2026-12-15T10:00:00+00:00"
        with patch.object(macos_agent.subprocess, "run", return_value=SimpleNamespace(stdout="[]")) as run:
            self.assertEqual(macos_agent.collect(checkpoint), [])
        command = run.call_args.args[0]
        self.assertIn('process CONTAINS[c] "sshd"', command[command.index("--predicate") + 1])
        self.assertIn("--start", command)
        self.assertNotIn("--last", command)

    def test_macos_retry_queue_deduplicates_and_stays_bounded(self):
        first = {"channel": "macOS/OpenBSM Audit", "record_id": "a"}
        duplicate = {"channel": "macos/openbsm audit", "record_id": "a"}
        second = {"channel": "macOS/Unified Log", "record_id": "b"}
        merged, overflow = macos_agent.merge_pending_events([first], [duplicate, second], limit=1)
        self.assertEqual(merged, [first])
        self.assertTrue(overflow)
        merged, overflow = macos_agent.merge_pending_events([first], [duplicate, second], limit=2)
        self.assertEqual(merged, [first, second])
        self.assertFalse(overflow)

    def test_macos_web_filter_applies_block_and_warning_hostnames(self):
        with tempfile.TemporaryDirectory() as folder:
            hosts_file = Path(folder) / "hosts"
            hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            policy = {
                "revision": "d" * 24,
                "blocked_domains": ["blocked.example"],
                "warning_domains": ["warning.example"],
            }
            with patch.object(macos_agent, "HOSTS_PATH", hosts_file), \
                    patch.object(macos_agent, "WEB_FILTER_CONTINUE_PATH", Path(folder) / "continue.json"), \
                    patch.object(macos_agent, "_start_block_page_servers") as start_server, \
                    patch.object(macos_agent.subprocess, "run", return_value=SimpleNamespace(returncode=0)):
                result = macos_agent.apply_domain_policy(policy)
            self.assertEqual(result["status"], "applied", result)
            hosts = hosts_file.read_text(encoding="utf-8")
            self.assertIn("127.0.0.1 blocked.example", hosts)
            self.assertIn("127.0.0.1 warning.example", hosts)
            self.assertIn("::1 blocked.example", hosts)
            self.assertIn("::1 warning.example", hosts)
            start_server.assert_called_once_with(["blocked.example"], ["warning.example"], "d" * 24)

    def test_macos_policy_revision_invalidates_warning_continue(self):
        with tempfile.TemporaryDirectory() as folder:
            allow_file = Path(folder) / "continue.json"
            hosts_file = Path(folder) / "hosts"
            hosts_file.write_text(
                "127.0.0.1 localhost\n" + macos_agent.POLICY_BEGIN + "\n"
                "127.0.0.1 warning.example\n::1 warning.example\n" + macos_agent.POLICY_END + "\n",
                encoding="utf-8",
            )
            with patch.object(macos_agent, "WEB_FILTER_CONTINUE_PATH", allow_file), \
                    patch.object(macos_agent, "HOSTS_PATH", hosts_file), \
                    patch.object(macos_agent, "_start_block_page_servers"), \
                    patch.object(macos_agent.subprocess, "run", return_value=SimpleNamespace(returncode=0)):
                macos_agent._grant_temporary_allow("warning.example", "a" * 24)
                result = macos_agent.apply_domain_policy({
                    "revision": "b" * 24,
                    "blocked_domains": ["warning.example"],
                })
            self.assertEqual(result["status"], "applied")
            self.assertIn("127.0.0.1 warning.example", hosts_file.read_text(encoding="utf-8"))

    def test_macos_warning_and_block_pages_are_served_locally(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), macos_agent._BlockPageHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}/"
        try:
            with tempfile.TemporaryDirectory() as folder:
                hosts_file = Path(folder) / "hosts"
                hosts_file.write_text(
                    "127.0.0.1 localhost\n" + macos_agent.POLICY_BEGIN + "\n"
                    "127.0.0.1 warning.example\n::1 warning.example\n" + macos_agent.POLICY_END + "\n",
                    encoding="utf-8",
                )
                with patch.object(macos_agent, "WEB_FILTER_CONTINUE_PATH", Path(folder) / "continue.json"), \
                        patch.object(macos_agent, "HOSTS_PATH", hosts_file), \
                        patch.object(macos_agent, "BLOCK_PAGE_DOMAINS", {"blocked.example"}), \
                        patch.object(macos_agent, "BLOCK_PAGE_WARNING_DOMAINS", {"warning.example"}), \
                        patch.object(macos_agent, "BLOCK_PAGE_POLICY_REVISION", "c" * 24), \
                        patch.object(macos_agent.subprocess, "run", return_value=SimpleNamespace(returncode=0)):
                    request = urllib.request.Request(base, headers={"Host": "warning.example"})
                    with urllib.request.urlopen(request, timeout=3) as response:
                        warning = response.read().decode("utf-8")
                        self.assertIn("form-action 'self'", response.headers.get("Content-Security-Policy", ""))
                    token = re.search(r"name='token' value='([^']+)'", warning).group(1)
                    accepted = urllib.request.Request(
                        base + "__cybershield_continue",
                        data=urllib.parse.urlencode({"token": token}).encode(),
                        headers={"Host": "warning.example", "Origin": "http://warning.example"},
                        method="POST",
                    )
                    with urllib.request.urlopen(accepted, timeout=3) as response:
                        self.assertIn(b"allowed for 10 minutes", response.read())
                    self.assertNotIn("127.0.0.1 warning.example", hosts_file.read_text(encoding="utf-8"))
                    blocked_request = urllib.request.Request(base, headers={"Host": "blocked.example"})
                    with self.assertRaises(urllib.error.HTTPError) as blocked:
                        urllib.request.urlopen(blocked_request, timeout=3)
                    self.assertEqual(blocked.exception.code, 403)
                    self.assertIn(b"Website blocked by CyberShield", blocked.exception.read())
                    blocked.exception.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_linux_warning_page_and_temporary_continue(self):
        page = linux_agent._make_warning_page("warning.example", "one-time-token")
        self.assertIn("Website warning from CyberShield", page)
        self.assertIn("one-time-token", page)
        self.assertIn("Continue to this site for 10 minutes", page)
        with tempfile.TemporaryDirectory() as folder:
            allow_file = Path(folder) / "continue.json"
            hosts_file = Path(folder) / "hosts"
            hosts_file.write_text(
                "127.0.0.1 localhost\n" + linux_agent.POLICY_BEGIN + "\n"
                "127.0.0.1 warning.example\n::1 warning.example\n" + linux_agent.POLICY_END + "\n",
                encoding="utf-8",
            )
            with patch.object(linux_agent, "WEB_FILTER_CONTINUE_PATH", allow_file), \
                    patch.object(linux_agent, "HOSTS_PATH", hosts_file), \
                    patch.object(linux_agent, "BLOCK_PAGE_DOMAINS", {"warning.example"}), \
                    patch.object(linux_agent, "BLOCK_PAGE_WARNING_DOMAINS", {"warning.example"}), \
                    patch.object(linux_agent.shutil, "which", return_value=None):
                linux_agent._grant_temporary_allow("warning.example", "a" * 24)
                self.assertIn("warning.example", linux_agent._active_continue_domains(revision="a" * 24))
                self.assertNotIn("warning.example", linux_agent._active_continue_domains(revision="b" * 24))
                self.assertNotIn("warning.example", linux_agent.BLOCK_PAGE_DOMAINS)
                self.assertNotIn("warning.example", linux_agent.BLOCK_PAGE_WARNING_DOMAINS)
                self.assertNotIn("127.0.0.1 warning.example", hosts_file.read_text(encoding="utf-8"))

    def test_linux_applies_warning_and_block_hostnames_together(self):
        with tempfile.TemporaryDirectory() as folder:
            hosts_file = Path(folder) / "hosts"
            hosts_file.write_text(
                "127.0.0.1 localhost\n" + linux_agent.POLICY_BEGIN + "\n"
                "127.0.0.1 warning.example\n::1 warning.example\n" + linux_agent.POLICY_END + "\n",
                encoding="utf-8",
            )
            policy = {
                "revision": "a" * 24,
                "blocked_domains": ["blocked.example"],
                "warning_domains": ["warning.example"],
            }
            with patch.object(linux_agent, "HOSTS_PATH", hosts_file), \
                    patch.object(linux_agent, "_start_block_page_servers") as start_server, \
                    patch.object(linux_agent.shutil, "which", return_value=None):
                result = linux_agent.apply_domain_policy(policy)
            self.assertEqual(result["status"], "applied")
            hosts = hosts_file.read_text(encoding="utf-8")
            self.assertIn("127.0.0.1 blocked.example", hosts)
            self.assertIn("127.0.0.1 warning.example", hosts)
            start_server.assert_called_once_with(["blocked.example"], ["warning.example"], "a" * 24)

    def test_linux_policy_change_invalidates_old_warning_continue(self):
        with tempfile.TemporaryDirectory() as folder:
            allow_file = Path(folder) / "continue.json"
            hosts_file = Path(folder) / "hosts"
            hosts_file.write_text(
                "127.0.0.1 localhost\n" + linux_agent.POLICY_BEGIN + "\n"
                "127.0.0.1 warning.example\n::1 warning.example\n" + linux_agent.POLICY_END + "\n",
                encoding="utf-8",
            )
            with patch.object(linux_agent, "WEB_FILTER_CONTINUE_PATH", allow_file), \
                    patch.object(linux_agent, "HOSTS_PATH", hosts_file), \
                    patch.object(linux_agent, "_start_block_page_servers"), \
                    patch.object(linux_agent.shutil, "which", return_value=None):
                linux_agent._grant_temporary_allow("warning.example", "a" * 24)
                # A newly published Block policy has a new revision, so the
                # previous warning exception cannot suppress its hosts entry.
                result = linux_agent.apply_domain_policy({
                    "revision": "b" * 24,
                    "blocked_domains": ["warning.example"],
                })
            self.assertEqual(result["status"], "applied")
            self.assertIn("127.0.0.1 warning.example", hosts_file.read_text(encoding="utf-8"))

    def test_linux_warning_interstitial_requires_same_origin_and_continues(self):
        with tempfile.TemporaryDirectory() as folder:
            hosts_file = Path(folder) / "hosts"
            hosts_file.write_text(
                "127.0.0.1 localhost\n" + linux_agent.POLICY_BEGIN + "\n"
                "127.0.0.1 warning.example\n::1 warning.example\n" + linux_agent.POLICY_END + "\n",
                encoding="utf-8",
            )
            allow_file = Path(folder) / "continue.json"
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), linux_agent._BlockPageHandler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}/"
            try:
                with patch.object(linux_agent, "WEB_FILTER_CONTINUE_PATH", allow_file), \
                        patch.object(linux_agent, "HOSTS_PATH", hosts_file), \
                        patch.object(linux_agent, "BLOCK_PAGE_DOMAINS", set()), \
                        patch.object(linux_agent, "BLOCK_PAGE_WARNING_DOMAINS", {"warning.example"}), \
                        patch.object(linux_agent, "BLOCK_PAGE_POLICY_REVISION", "c" * 24), \
                        patch.object(linux_agent.shutil, "which", return_value=None):
                    request = urllib.request.Request(base, headers={"Host": "warning.example"})
                    with urllib.request.urlopen(request, timeout=3) as response:
                        self.assertIn("form-action 'self'", response.headers.get("Content-Security-Policy", ""))
                        page = response.read().decode("utf-8")
                    token = re.search(r"name='token' value='([^']+)'", page).group(1)
                    bad_origin = urllib.request.Request(
                        base + "__cybershield_continue",
                        data=urllib.parse.urlencode({"token": token}).encode(),
                        headers={"Host": "warning.example", "Origin": "https://evil.example"},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as rejected:
                        urllib.request.urlopen(bad_origin, timeout=3)
                    self.assertEqual(rejected.exception.code, 403)
                    rejected.exception.close()
                    accepted = urllib.request.Request(
                        base + "__cybershield_continue",
                        data=urllib.parse.urlencode({"token": token}).encode(),
                        headers={"Host": "warning.example", "Origin": "http://warning.example"},
                        method="POST",
                    )
                    with urllib.request.urlopen(accepted, timeout=3) as response:
                        self.assertEqual(response.status, 200)
                        self.assertIn(b"allowed for 10 minutes", response.read())
                    self.assertNotIn("127.0.0.1 warning.example", hosts_file.read_text(encoding="utf-8"))
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)

    def test_macos_auditpipe_reads_all_records_from_one_buffered_chunk(self):
        class FakePipe:
            stdout = SimpleNamespace(fileno=lambda: 73)
            _cybershield_pending = b""

            @staticmethod
            def poll():
                return None

        pipe = FakePipe()
        raw_records = (
            b"20,128,11,6152,0,1797156000.123\n"
            b"20,128,11,6153,0,1797156001.123\n"
        )
        with patch.object(macos_agent.select, "select", side_effect=lambda *_args: ([pipe.stdout], [], []) if not getattr(pipe, "_read_once", False) else ([], [], [])), \
                patch.object(macos_agent.os, "read", side_effect=lambda *_args: (setattr(pipe, "_read_once", True) or raw_records)):
            records, available = macos_agent.collect_bsm(pipe, {6152: "AUE_login", 6153: "AUE_logout"})
        self.assertTrue(available)
        self.assertEqual([record["event_id"] for record in records], [6152, 6153])
        self.assertEqual(pipe._cybershield_pending, b"")

    def test_macos_auditpipe_keeps_partial_record_until_next_poll(self):
        class FakePipe:
            stdout = SimpleNamespace(fileno=lambda: 74)
            _cybershield_pending = b""

            @staticmethod
            def poll():
                return None

        pipe = FakePipe()
        fragments = iter((b"20,128,11,6152,0,1797156000.123", b"\n"))
        ready = ([pipe.stdout], [], [])
        idle = ([], [], [])
        with patch.object(macos_agent.select, "select", side_effect=(ready, idle, ready, idle)), \
                patch.object(macos_agent.os, "read", side_effect=lambda *_args: next(fragments)):
            first, first_available = macos_agent.collect_bsm(pipe, {6152: "AUE_login"})
            second, second_available = macos_agent.collect_bsm(pipe, {6152: "AUE_login"})
        self.assertTrue(first_available)
        self.assertTrue(second_available)
        self.assertEqual(first, [])
        self.assertEqual([record["event_id"] for record in second], [6152])


class FlaskWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db_file = tempfile.NamedTemporaryFile(suffix=".sqlite3", delete=False)
        cls.db_file.close()
        cls.app = app_module.create_app()
        cls.app.config.update(
            TESTING=True,
            SECRET_KEY="offline-regression-test-key",
            DATABASE_URL="",
            DATABASE=cls.db_file.name,
            SESSION_COOKIE_SECURE=False,
        )
        app_module.init_db(cls.app)

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.db_file.name)

    def setUp(self):
        self.client = self.app.test_client()
        with self.app.app_context():
            db = app_module.get_db()
            for table in ("endpoint_investigation_cases", "endpoint_events", "endpoint_agents", "scans", "scan_rate_limits", "admin_activity", "users"):
                db.execute(f"DELETE FROM {table}")
            cursor = db.execute(
                "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'admin') RETURNING id",
                ("regression@example.invalid", app_module.generate_password_hash("test-only-password")),
            )
            self.user_id = cursor.fetchone()["id"]
            password_hash = db.execute("SELECT password_hash FROM users WHERE id = ?", (self.user_id,)).fetchone()["password_hash"]
            db.commit()
        with self.app.app_context():
            password_token = app_module.make_password_token(password_hash)
        with self.client.session_transaction() as session:
            session["user_id"] = self.user_id
            session["password_token"] = password_token

    def csrf(self, path):
        response = self.client.get(path)
        match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', response.data)
        self.assertIsNotNone(match, f"CSRF token missing from {path}")
        return match.group(1).decode()

    def test_dashboard_and_tool_routes_render(self):
        for path in (
            "/admin", "/admin/activity", "/account/agents", "/account/agent-dashboard",
            "/api/agent/dashboard", "/alerts-history", "/reports", "/admin/users",
            "/account/password", "/tools/url", "/tools/file", "/tools/logs", "/tools/logs/investigation",
            "/health", "/robots.txt", "/sitemap.xml",
        ):
            with self.subTest(path=path):
                self.assertIn(self.client.get(path).status_code, (200, 302))
        dashboard = self.client.get("/account/agent-dashboard")
        self.assertIn(b"Agent health &amp; event-source coverage", dashboard.data)
        self.assertIn(b"Sources reporting (24h)", dashboard.data)
        self.assertIn(b"href=\"/tools/logs/investigation\"", dashboard.data)
        self.assertIn(b"investigation-action", dashboard.data)
        self.assertNotIn(b"side-sub-link", dashboard.data)

    def test_login_registration_logout_and_oauth_fallback(self):
        anonymous = self.app.test_client()
        response = anonymous.get("/login")
        token = re.search(rb'name="csrf_token"\s+value="([^"]+)"', response.data).group(1).decode()
        response = anonymous.post("/login", data={"csrf_token": token, "email": "regression@example.invalid", "password": "incorrect"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"incorrect", response.data.lower())
        response = anonymous.post("/login", data={"csrf_token": token, "email": "regression@example.invalid", "password": "test-only-password"})
        self.assertEqual(response.status_code, 302)
        response = anonymous.get("/admin")
        token = re.search(rb'name="csrf_token"\s+value="([^"]+)"', response.data).group(1).decode()
        self.assertEqual(anonymous.post("/logout", data={"csrf_token": token}).status_code, 302)

        registrar = self.app.test_client()
        response = registrar.get("/register")
        token = re.search(rb'name="csrf_token"\s+value="([^"]+)"', response.data).group(1).decode()
        response = registrar.post("/register", data={
            "csrf_token": token,
            "email": "new-user@example.invalid",
            "password": "another-test-password-456",
            "password_confirmation": "another-test-password-456",
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(registrar.get("/dashboard").status_code, 200)
        self.assertEqual(anonymous.get("/auth/google").status_code, 302)

    def test_agent_create_revoke_and_delete_lifecycle(self):
        response = self.client.get("/account/agents")
        token = re.search(rb'name="csrf_token"\s+value="([^"]+)"', response.data).group(1).decode()
        response = self.client.post("/account/agents", data={
            "csrf_token": token, "action": "create", "name": "Fixture Linux device", "platform": "linux",
        })
        self.assertEqual(response.status_code, 200)
        with self.app.app_context():
            agent = app_module.get_db().execute("SELECT id, revoked_at FROM endpoint_agents WHERE name = ?", ("Fixture Linux device",)).fetchone()
        self.assertIsNotNone(agent)
        self.assertIn(b"Copy token", response.data)
        response = self.client.post(f"/account/agents/{agent['id']}/revoke", data={"csrf_token": token})
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            revoked = app_module.get_db().execute("SELECT revoked_at FROM endpoint_agents WHERE id = ?", (agent["id"],)).fetchone()
        self.assertIsNotNone(revoked["revoked_at"])
        response = self.client.post(f"/account/agents/{agent['id']}/delete", data={"csrf_token": token})
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            deleted = app_module.get_db().execute("SELECT id FROM endpoint_agents WHERE id = ?", (agent["id"],)).fetchone()
        self.assertIsNone(deleted)

    def test_web_filter_allow_warning_block_rules_and_latest_match_wins(self):
        token = "fixture-web-filter-token"
        with self.app.app_context():
            db = app_module.get_db()
            agent_id = db.execute(
                "INSERT INTO endpoint_agents (user_id, name, platform, token_hash) VALUES (?, ?, ?, ?) RETURNING id",
                (self.user_id, "Web filter fixture", "windows", hashlib.sha256(token.encode()).hexdigest()),
            ).fetchone()["id"]
            db.commit()

        csrf = self.csrf("/account/edr-xdr")
        policies = [
            ("Block rule", "block", "blocked.example"),
            ("Warning rule", "warning", "warning.example"),
            ("Allow rule", "allow", "allowed.example"),
        ]
        for name, action, domain in policies:
            response = self.client.post("/account/edr-xdr/policies", data={
                "csrf_token": csrf, "name": name, "agent_id": str(agent_id),
                "action": action, "domains": domain,
            })
            self.assertEqual(response.status_code, 302)

        response = self.client.post(
            "/api/agent/events",
            headers={"Authorization": f"Bearer {token}"},
            json={"events": []},
        )
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(response.json["policy"]["blocked_domains"], ["blocked.example"])
        self.assertEqual(response.json["policy"]["warning_domains"], ["warning.example"])
        self.assertEqual(response.json["policy"]["allowed_domains"], ["allowed.example"])

        response = self.client.post("/account/edr-xdr/policies", data={
            "csrf_token": csrf, "name": "Later allow", "agent_id": str(agent_id),
            "action": "allow", "domains": "blocked.example",
        })
        self.assertEqual(response.status_code, 302)
        response = self.client.post(
            "/api/agent/events",
            headers={"Authorization": f"Bearer {token}"},
            json={"events": []},
        )
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertNotIn("blocked.example", response.json["policy"]["blocked_domains"])
        self.assertIn("blocked.example", response.json["policy"]["allowed_domains"])

        page = self.client.get("/account/edr-xdr")
        self.assertIn(b"Warning \xe2\x80\x94 show a CyberShield warning page (Windows, Linux, and macOS)", page.data)
        self.assertIn(b"branded interstitial", page.data)
        self.assertIn(b"macOS agent v1.6.0", page.data)

    def test_warning_policy_is_created_and_delivered_to_linux_and_macos(self):
        token = "fixture-linux-warning-token"
        with self.app.app_context():
            db = app_module.get_db()
            linux_id = db.execute(
                "INSERT INTO endpoint_agents (user_id, name, platform, token_hash, agent_version) VALUES (?, ?, ?, ?, ?) RETURNING id",
                (self.user_id, "Warning Kali", "linux", hashlib.sha256(token.encode()).hexdigest(), "1.7.0"),
            ).fetchone()["id"]
            macos_token = "fixture-macos-warning-token"
            macos_id = db.execute(
                "INSERT INTO endpoint_agents (user_id, name, platform, token_hash, agent_version) VALUES (?, ?, ?, ?, ?) RETURNING id",
                (self.user_id, "Warning Mac", "macos", hashlib.sha256(macos_token.encode()).hexdigest(), "1.6.0"),
            ).fetchone()["id"]
            db.commit()
        csrf = self.csrf("/account/edr-xdr")
        response = self.client.post("/account/edr-xdr/policies", data={
            "csrf_token": csrf, "name": "Warn Kali", "agent_id": str(linux_id),
            "action": "warning", "domains": "warning.example",
        })
        self.assertEqual(response.status_code, 302)
        response = self.client.post("/api/agent/events", headers={"Authorization": f"Bearer {token}"}, json={"events": []})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(response.json["policy"]["warning_domains"], ["warning.example"])
        mac_response = self.client.post("/account/edr-xdr/policies", data={
            "csrf_token": csrf, "name": "Warn Mac", "agent_id": str(macos_id),
            "action": "warning", "domains": "mac-warning.example",
        })
        self.assertEqual(mac_response.status_code, 302)
        mac_checkin = self.client.post("/api/agent/events", headers={"Authorization": f"Bearer {macos_token}"}, json={"events": []})
        self.assertEqual(mac_checkin.status_code, 200, mac_checkin.get_data(as_text=True))
        self.assertEqual(mac_checkin.json["policy"]["warning_domains"], ["mac-warning.example"])
        applied_ack = {"revision": mac_checkin.json["policy"]["revision"], "status": "applied", "error": ""}
        mac_checkin = self.client.post(
            "/api/agent/events",
            headers={"Authorization": f"Bearer {macos_token}"},
            json={"agent_version": "1.6.0", "events": [], "policy_ack": applied_ack},
        )
        self.assertEqual(mac_checkin.status_code, 200, mac_checkin.get_data(as_text=True))
        page = self.client.get("/account/edr-xdr")
        self.assertIn(b"Applied \xc2\xb7 warning interstitial", page.data)

    def test_endpoint_investigation_shows_alert_and_attack_candidate_from_agent_event(self):
        token = "fixture-investigation-token"
        with self.app.app_context():
            db = app_module.get_db()
            db.execute(
                "INSERT INTO endpoint_agents (user_id, name, platform, token_hash) VALUES (?, ?, ?, ?)",
                (self.user_id, "Investigation fixture", "windows", hashlib.sha256(token.encode()).hexdigest()),
            )
            db.commit()
        response = self.client.post(
            "/api/agent/events",
            headers={"Authorization": f"Bearer {token}"},
            json={"agent_version": "test", "events": [{
                "channel": "Security", "event_id": 4698, "record_id": "148",
                "event_time": "2026-12-13T10:00:00Z",
                "source_ip": "198.51.100.25", "source_port": 5522,
                "destination_ip": "203.0.113.20", "destination_port": 445,
                "network_protocol": "6", "network_direction": "Inbound",
            }]},
        )
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        page = self.client.get("/tools/logs/investigation?platform=windows")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Windows scheduled task created", page.data)
        self.assertIn(b"T1053.005", page.data)
        self.assertIn(b"Configured alert rule", page.data)
        self.assertIn(b"198.51.100.25:5522", page.data)
        self.assertIn(b"203.0.113.20:445", page.data)
        self.assertIn(b"TCP", page.data)
        self.assertIn(b"Record / event time", page.data)
        self.assertIn(b"Severity breakdown", page.data)
        with self.app.app_context():
            event_id = app_module.get_db().execute(
                "SELECT id FROM endpoint_events WHERE source_ref = ?", ("security:148",)
            ).fetchone()["id"]
        case_csrf = self.csrf("/tools/logs/investigation?platform=windows")
        saved = self.client.post(f"/tools/logs/investigation/{event_id}/case", data={
            "csrf_token": case_csrf, "status": "investigating", "analyst_notes": "Confirmed with the device owner.",
            "platform": "windows", "severity": "all",
        })
        self.assertEqual(saved.status_code, 302)
        updated = self.client.get("/tools/logs/investigation?platform=windows")
        self.assertIn(b"Investigating", updated.data)
        self.assertIn(b"Confirmed with the device owner.", updated.data)
        saved_again = self.client.post(f"/tools/logs/investigation/{event_id}/case", data={
            "csrf_token": case_csrf, "status": "resolved", "analyst_notes": "Reviewed; no action needed.",
            "platform": "windows", "severity": "all",
        })
        self.assertEqual(saved_again.status_code, 302)
        with self.app.app_context():
            case = app_module.get_db().execute(
                "SELECT status, analyst_notes FROM endpoint_investigation_cases WHERE event_id = ?", (event_id,)
            ).fetchone()
        self.assertEqual(case["status"], "resolved")
        self.assertEqual(case["analyst_notes"], "Reviewed; no action needed.")
        invalid_status = self.client.post(f"/tools/logs/investigation/{event_id}/case", data={
            "csrf_token": case_csrf, "status": "dismissed", "analyst_notes": "",
        })
        self.assertEqual(invalid_status.status_code, 400)
        oversized_notes = self.client.post(f"/tools/logs/investigation/{event_id}/case", data={
            "csrf_token": case_csrf, "status": "resolved", "analyst_notes": "x" * 2001,
        })
        self.assertEqual(oversized_notes.status_code, 400)
        empty_filter = self.client.get("/tools/logs/investigation?severity=Critical")
        self.assertEqual(empty_filter.status_code, 200)
        self.assertIn(b"No matching detection candidates", empty_filter.data)
        with self.app.app_context():
            db = app_module.get_db()
            db.execute("DELETE FROM endpoint_events WHERE id = ?", (event_id,))
            db.commit()
            expired_case = db.execute(
                "SELECT event_id FROM endpoint_investigation_cases WHERE event_id = ?", (event_id,)
            ).fetchone()
        self.assertIsNone(expired_case)

    def test_agent_bulk_ingest_is_idempotent_and_keeps_auth_alerts(self):
        token = "fixture-bulk-agent-token"
        with self.app.app_context():
            db = app_module.get_db()
            agent_id = db.execute(
                "INSERT INTO endpoint_agents (user_id, name, platform, token_hash) VALUES (?, ?, ?, ?) RETURNING id",
                (self.user_id, "Bulk ingest fixture", "windows", hashlib.sha256(token.encode()).hexdigest()),
            ).fetchone()["id"]
            db.commit()

        events = [
            {
                "channel": "Security", "event_id": 4625, "record_id": str(index),
                "event_time": f"2026-12-13T10:{index // 60:02d}:{index % 60:02d}Z",
                "source_ip": "198.51.100.25",
            }
            for index in range(1, 76)
        ]
        events.append({
            "channel": "Security", "event_id": 4624, "record_id": "76",
            "event_time": "2026-12-13T10:02:00Z", "source_ip": "198.51.100.25",
        })
        headers = {"Authorization": f"Bearer {token}"}
        response = self.client.post("/api/agent/events", headers=headers, json={"events": events})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(response.json["accepted"], len(events))

        with self.app.app_context():
            db = app_module.get_db()
            alerts = db.execute(
                "SELECT source_ref, alert_level FROM endpoint_events WHERE agent_id = ? AND alert_level = 'High'",
                (agent_id,),
            ).fetchall()
        self.assertEqual({row["source_ref"] for row in alerts}, {"security:5", "security:76"})

        duplicate = self.client.post("/api/agent/events", headers=headers, json={"events": events})
        self.assertEqual(duplicate.status_code, 200, duplicate.get_data(as_text=True))
        self.assertEqual(duplicate.json["accepted"], 0)

    def test_endpoint_investigation_limits_user_to_owned_devices(self):
        password_hash = app_module.generate_password_hash("other-user-test-password")
        with self.app.app_context():
            db = app_module.get_db()
            user_id = db.execute(
                "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'user') RETURNING id",
                ("isolated-user@example.invalid", password_hash),
            ).fetchone()["id"]
            db.execute(
                "INSERT INTO endpoint_agents (user_id, name, platform, token_hash) VALUES (?, ?, ?, ?)",
                (user_id, "Owned investigation device", "windows", hashlib.sha256(b"owned-token").hexdigest()),
            )
            owned_agent_id = db.execute(
                "SELECT id FROM endpoint_agents WHERE name = ?", ("Owned investigation device",)
            ).fetchone()["id"]
            db.execute(
                "INSERT INTO endpoint_events (agent_id, source_ref, event_time, channel, event_id, event_name, alert_level, alert_text) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (owned_agent_id, "security:owned-1", "2026-12-13T10:00:00+00:00", "Security", 1102,
                 "Windows Security audit log cleared", "High", "Review the source device."),
            )
            foreign_agent_id = db.execute(
                "INSERT INTO endpoint_agents (user_id, name, platform, token_hash) VALUES (?, ?, ?, ?) RETURNING id",
                (self.user_id, "Admin-only investigation device", "windows", hashlib.sha256(b"admin-only-token").hexdigest()),
            ).fetchone()["id"]
            db.execute(
                "INSERT INTO endpoint_events (agent_id, source_ref, event_time, channel, event_id, event_name, alert_level, alert_text) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (foreign_agent_id, "security:admin-only", "2026-12-13T10:00:00+00:00", "Security", 1102,
                 "Windows Security audit log cleared", "High", "Admin-only event."),
            )
            foreign_event_id = db.execute(
                "SELECT id FROM endpoint_events WHERE source_ref = ?", ("security:admin-only",)
            ).fetchone()["id"]
            db.commit()
            password_token = app_module.make_password_token(password_hash)
        user_client = self.app.test_client()
        with user_client.session_transaction() as session:
            session["user_id"] = user_id
            session["password_token"] = password_token
        page = user_client.get("/tools/logs/investigation")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Owned investigation device", page.data)
        self.assertNotIn(b"Investigation fixture", page.data)
        user_csrf = re.search(rb'name="csrf_token"\s+value="([^"]+)"', page.data).group(1).decode()
        unauthorized = user_client.post(f"/tools/logs/investigation/{foreign_event_id}/case", data={
            "csrf_token": user_csrf, "status": "resolved", "analyst_notes": "Should not save.",
        })
        self.assertEqual(unauthorized.status_code, 404)

    def test_url_scan_missing_vendor_result_regression(self):
        token = self.csrf("/tools/url")
        result = {"target": "https://example.test", "risk": "Normal", "summary": "Offline fixture result", "findings": [], "virustotal": None}
        with patch.object(app_module, "analyze_url_live", return_value=result):
            response = self.client.post("/tools/url", data={"csrf_token": token, "target": "https://example.test"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Offline fixture result", response.data)

    def test_saved_log_report_detail_pdf_and_csv_exports(self):
        token = self.csrf("/tools/logs")
        response = self.client.post("/tools/logs", data={
            "csrf_token": token,
            "log_text": (DATASETS / "mixed-security.log").read_text(encoding="utf-8"),
        })
        self.assertEqual(response.status_code, 200)
        with self.app.app_context():
            scan = app_module.get_db().execute(
                "SELECT id FROM scans WHERE module = 'Log Analysis' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        self.assertIsNotNone(scan)
        scan_id = scan["id"]
        self.assertEqual(self.client.get(f"/scans/{scan_id}").status_code, 200)
        pdf = self.client.get(f"/scans/{scan_id}/report.pdf")
        self.assertEqual(pdf.status_code, 200)
        self.assertEqual(pdf.mimetype, "application/pdf")
        self.assertEqual(self.client.get("/reports").status_code, 200)
        csv_report = self.client.get("/reports/download")
        self.assertEqual(csv_report.status_code, 200)
        self.assertEqual(csv_report.mimetype, "text/csv")

    def test_guest_free_scan_limit(self):
        guest = self.app.test_client()
        token = re.search(rb'name="csrf_token"\s+value="([^"]+)"', guest.get("/tools/url").data).group(1).decode()
        fixture_result = {"target": "https://example.test", "risk": "Normal", "summary": "Guest fixture", "findings": [], "virustotal": None}
        with patch.object(app_module, "analyze_url_live", return_value=fixture_result) as scanner:
            for _ in range(4):
                response = guest.post("/tools/url", data={"csrf_token": token, "target": "https://example.test"})
                self.assertEqual(response.status_code, 200)
            response = guest.post("/tools/url", data={"csrf_token": token, "target": "https://example.test"})
        self.assertEqual(response.status_code, 429)
        self.assertEqual(scanner.call_count, 4)

    def test_local_file_and_log_upload_routes(self):
        token = self.csrf("/tools/file")
        response = self.client.post(
            "/tools/file",
            data={"csrf_token": token, "file": (io.BytesIO(b"%PDF-1.4\n%%EOF"), "sample.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        token = self.csrf("/tools/logs")
        response = self.client.post(
            "/tools/logs",
            data={"csrf_token": token, "log_text": (DATASETS / "mixed-security.log").read_text(encoding="utf-8")},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"MITRE ATT&amp;CK candidate mappings", response.data)

    def test_all_configured_agent_event_options_ingest(self):
        tokens = {}
        with self.app.app_context():
            db = app_module.get_db()
            for platform in ("windows", "linux", "macos"):
                token = f"fixture-token-{platform}"
                tokens[platform] = token
                db.execute(
                    "INSERT INTO endpoint_agents (user_id, name, platform, token_hash) VALUES (?, ?, ?, ?)",
                    (self.user_id, platform, platform, hashlib.sha256(token.encode()).hexdigest()),
                )
            db.commit()

        test_sets = {
            "windows": list(app_module.WINDOWS_AGENT_EVENT_RULES),
            "linux": list(app_module.POSIX_AGENT_EVENT_RULES["linux"]),
            "macos": list(app_module.POSIX_AGENT_EVENT_RULES["macos"]) + [("macos/openbsm audit", 6152)],
        }
        for platform, supported in test_sets.items():
            events = [
                {"channel": channel, "event_id": event_id, "record_id": str(index), "event_time": "2026-12-13T10:00:00Z"}
                for index, (channel, event_id) in enumerate(supported, start=1)
            ]
            response = self.client.post(
                "/api/agent/events",
                headers={"Authorization": f"Bearer {tokens[platform]}"},
                json={"events": events},
            )
            with self.subTest(platform=platform):
                self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
                self.assertEqual(response.json["accepted"], len(supported))
        agent_report = self.client.get("/account/agents/report.pdf")
        self.assertEqual(agent_report.status_code, 200)
        self.assertEqual(agent_report.mimetype, "application/pdf")

        dashboard = self.client.get("/api/agent/dashboard?range=all")
        self.assertEqual(dashboard.status_code, 200, dashboard.get_data(as_text=True))
        devices = {device["platform"].lower(): device for device in dashboard.json["devices"]}
        for platform, expected_channel in (("windows", "Security"), ("linux", "Linux/auditd"), ("macos", "macOS/OpenBSM Audit")):
            with self.subTest(coverage_platform=platform):
                sources = {item["channel"]: item for item in devices[platform]["event_sources"]}
                self.assertIn(expected_channel, sources)
                self.assertGreater(sources[expected_channel]["event_count"], 0)
                self.assertTrue(sources[expected_channel]["last_received_at"])

        filtered = self.client.get("/api/agent/dashboard?q=search%20event_id%3D4625%20%7C%20table%20event_id%20source_ip%20record_id%20%7C%20head%2010&range=all")
        self.assertEqual(filtered.status_code, 200, filtered.get_data(as_text=True))
        self.assertEqual(filtered.json["display_fields"], ["event_id", "source_ip", "record_id"])
        self.assertTrue(any(event["event_id"] == 4625 for event in filtered.json["events"]))
        stats = self.client.get("/api/agent/dashboard?q=search%20platform%3Dlinux%20%7C%20stats%20count%20by%20event_id&range=all")
        self.assertEqual(stats.status_code, 200, stats.get_data(as_text=True))
        self.assertIsNotNone(stats.json["stats"])
        rejected = self.client.get("/api/agent/dashboard?q=search%20event_id%3D4625%20%7C%20delete&range=all")
        self.assertEqual(rejected.status_code, 400)


if __name__ == "__main__":
    unittest.main()
