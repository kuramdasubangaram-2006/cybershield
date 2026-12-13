"""Offline regression tests using synthetic, non-production security fixtures."""

import hashlib
import io
import os
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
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
            for table in ("endpoint_events", "endpoint_agents", "scans", "scan_rate_limits", "admin_activity", "users"):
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
            "/account/password", "/tools/url", "/tools/file", "/tools/logs",
            "/health", "/robots.txt", "/sitemap.xml",
        ):
            with self.subTest(path=path):
                self.assertIn(self.client.get(path).status_code, (200, 302))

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


if __name__ == "__main__":
    unittest.main()
