#!/usr/bin/env python3
"""CyberShield Linux systemd-journal agent; sends selected auth-event metadata only."""
import argparse
import datetime as dt
import errno
import getpass
import hashlib
import html
import http.server
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ENDPOINT = "https://cybershield-kb.onrender.com/api/agent/events"
VERSION = "1.7.2"
INSTALL_DIR = Path("/opt/cybershield")
SCRIPT_PATH = INSTALL_DIR / "linux_agent.py"
STATE_DIR = Path("/var/lib/cybershield-agent")
TOKEN_PATH = STATE_DIR / "device-token"
STATE_PATH = STATE_DIR / "state.json"
WEB_FILTER_DIR = STATE_DIR / "web-filter"
WEB_FILTER_CA_KEY = WEB_FILTER_DIR / "root-ca.key"
WEB_FILTER_CA_CERT = WEB_FILTER_DIR / "root-ca.crt"
WEB_FILTER_LEAF_KEY = WEB_FILTER_DIR / "block-page.key"
WEB_FILTER_LEAF_CERT = WEB_FILTER_DIR / "block-page.crt"
WEB_FILTER_CONTINUE_PATH = WEB_FILTER_DIR / "continue.json"
FIREFOX_POLICY_PATH = Path("/etc/firefox/policies/policies.json")
SYSTEM_CA_CERT = Path("/usr/local/share/ca-certificates/cybershield-web-filter.crt")
FIREFOX_TRUST_MODULE_NAME = "CyberShield System Trust"
UNIT_PATH = Path("/etc/systemd/system/cybershield-agent.service")
HOSTS_PATH = Path("/etc/hosts")
POLICY_BEGIN = "# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY"
POLICY_END = "# END CYBERSHIELD DOMAIN BLOCK POLICY"
BLOCK_PAGE_SERVERS = []
BLOCK_PAGE_DOMAINS = set()
BLOCK_PAGE_WARNING_DOMAINS = set()
BLOCK_PAGE_POLICY_REVISION = ""
BLOCK_PAGE_CERT_DOMAINS = set()
BLOCK_PAGE_LOADED_CERT_DOMAINS = set()
BLOCK_PAGE_CERT_CHECK_AT = 0.0
BLOCK_PAGE_LOCK = threading.RLock()
CONTINUE_TOKENS = {}
CONTINUE_TOKEN_LOCK = threading.Lock()
CONTINUE_SECONDS = 10 * 60
CONTINUE_TOKEN_SECONDS = 5 * 60
IP_PATTERN = re.compile(r"(?<![\w:])(?:\d{1,3}\.){3}\d{1,3}(?!\d)|(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
AUDIT_LOG_PATH = Path("/var/log/audit/audit.log")
AUDIT_TYPE_IDS = {
    "USER_AUTH": 1100, "USER_ACCT": 1101, "USER_MGMT": 1102,
    "CRED_ACQ": 1103, "CRED_DISP": 1104, "USER_START": 1105,
    "USER_END": 1106, "USER_AVC": 1107, "USER_CHAUTHTOK": 1108,
    "USER_ERR": 1109, "CRED_REFR": 1110, "USYS_CONFIG": 1111,
    "USER_LOGIN": 1112, "USER_LOGOUT": 1113, "ADD_USER": 1114,
    "DEL_USER": 1115, "ADD_GROUP": 1116, "DEL_GROUP": 1117,
    "DAC_CHECK": 1118, "CHGRP_ID": 1119, "USER_SELINUX_ERR": 1122,
    "USER_CMD": 1123, "USER_TTY": 1124, "CHUSER_ID": 1125,
    "GRP_AUTH": 1126, "MAC_CHECK": 1127, "ACCT_LOCK": 1128,
    "ACCT_UNLOCK": 1129, "SERVICE_START": 1135, "SERVICE_STOP": 1136,
    "SYSCALL": 1300, "PATH": 1302, "IPC": 1303, "SOCKETCALL": 1304,
    "CONFIG_CHANGE": 1305, "SOCKADDR": 1306, "CWD": 1307,
    "EXECVE": 1309, "MQ_OPEN": 1312, "MQ_SENDRECV": 1313,
    "MQ_NOTIFY": 1314, "MQ_GETSETATTR": 1315, "KERNEL_OTHER": 1316,
    "FD_PAIR": 1317, "OBJ_PID": 1318, "TTY": 1319, "EOE": 1320,
    "BPRM_FCAPS": 1321, "CAPSET": 1322, "MMAP": 1323,
    "NETFILTER_PKT": 1324, "NETFILTER_CFG": 1325, "SECCOMP": 1326,
    "PROCTITLE": 1327, "KERN_MODULE": 1330, "AVC": 1400,
}
AUDIT_TYPE_NAMES = {value: key for key, value in AUDIT_TYPE_IDS.items()}
AUDIT_HEADER = re.compile(
    r"^type=(?P<type>[A-Z0-9_]+|[0-9]+)\s+msg=audit\((?P<time>[0-9]+(?:\.[0-9]+)?):(?P<serial>[0-9]+)\):"
)


def require_linux():
    if not sys.platform.startswith("linux"):
        raise SystemExit("This agent runs on Linux only.")


def admin_required():
    if os.geteuid() != 0:
        raise SystemExit("Run this command with sudo so it can read system authentication logs and install the service.")


def secure_write(path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    os.chmod(temporary, mode)
    temporary.replace(path)
    os.chmod(path, mode)


def _run_checked(command, error_message):
    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    if result.returncode:
        detail = (result.stderr or result.stdout or "").strip()
        raise RuntimeError((error_message + (": " + detail if detail else ""))[:220])
    return result


def _ensure_web_filter_certificate():
    WEB_FILTER_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(WEB_FILTER_DIR, 0o700)
    if WEB_FILTER_CA_CERT.is_file() and WEB_FILTER_CA_KEY.is_file():
        return
    WEB_FILTER_CA_CERT.unlink(missing_ok=True)
    WEB_FILTER_CA_KEY.unlink(missing_ok=True)
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("OpenSSL is required for CyberShield HTTPS block pages. Install openssl and run the agent installer again.")
    config = WEB_FILTER_DIR / "root-ca.cnf"
    config.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=ca\nprompt=no\n"
        "[dn]\nCN=CyberShield Linux Web Filter Root\n"
        "[ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n"
        "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )
    os.chmod(config, 0o600)
    _run_checked([
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1825",
        "-keyout", str(WEB_FILTER_CA_KEY), "-out", str(WEB_FILTER_CA_CERT),
        "-config", str(config),
    ], "Could not create the CyberShield local certificate")
    os.chmod(WEB_FILTER_CA_KEY, 0o600)
    os.chmod(WEB_FILTER_CA_CERT, 0o644)
    config.unlink(missing_ok=True)


def _install_firefox_ca_policy():
    module_candidates = [
        Path("/usr/lib/p11-kit-trust.so"),
        Path("/usr/lib64/pkcs11/p11-kit-trust.so"),
        *Path("/usr/lib").glob("*/pkcs11/p11-kit-trust.so"),
    ]
    module_path = next((path for path in module_candidates if path.is_file()), None)
    try:
        policy = json.loads(FIREFOX_POLICY_PATH.read_text(encoding="utf-8")) if FIREFOX_POLICY_PATH.exists() else {"policies": {}}
        if not isinstance(policy, dict) or not isinstance(policy.get("policies", {}), dict):
            raise ValueError("Firefox policies.json has an unexpected format.")
        policies = policy.setdefault("policies", {})
        certificates = policies.setdefault("Certificates", {})
        if not isinstance(certificates, dict):
            raise ValueError("Firefox Certificates policy is not an object.")
        installed_certs = certificates.setdefault("Install", [])
        if not isinstance(installed_certs, list):
            raise ValueError("Firefox Certificates Install policy is not a list.")
        certificate_path = str(SYSTEM_CA_CERT)
        if certificate_path not in installed_certs:
            installed_certs.append(certificate_path)

        # Also expose the distro trust store when available. The Certificates
        # Install policy above imports CyberShield's CA directly into Firefox,
        # which avoids relying solely on p11-kit module discovery on Kali.
        if module_path:
            devices = policies.setdefault("SecurityDevices", {})
            if not isinstance(devices, dict):
                raise ValueError("Firefox SecurityDevices policy is not an object.")
            additions = devices.setdefault("Add", {})
            if not isinstance(additions, dict):
                raise ValueError("Firefox SecurityDevices Add policy is not an object.")
            existing_module = additions.get(FIREFOX_TRUST_MODULE_NAME)
            if existing_module and existing_module != str(module_path):
                raise ValueError("A different Firefox module already uses CyberShield's trust-module name.")
            additions[FIREFOX_TRUST_MODULE_NAME] = str(module_path)
        FIREFOX_POLICY_PATH.parent.mkdir(parents=True, exist_ok=True)
        secure_write(FIREFOX_POLICY_PATH, json.dumps(policy, indent=2) + "\n", 0o644)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        raise RuntimeError("Could not safely add Firefox's CyberShield certificate policy: " + str(error)) from error


def trust_web_filter_certificate():
    _ensure_web_filter_certificate()
    if SYSTEM_CA_CERT.is_file():
        _run_checked(["update-ca-certificates"], "Could not update the Linux system certificate store")
        _install_firefox_ca_policy()
        return
    print("CyberShield will install a local certificate so Firefox can show branded notices for policy-blocked HTTPS sites.")
    print("The local page does not forward website traffic or upload page content. This adds CyberShield's root certificate to the system trust store and configures Firefox to read that store.")
    print("Certificate SHA-256:", hashlib.sha256(WEB_FILTER_CA_CERT.read_bytes()).hexdigest().upper())
    if getpass.getpass("Type TRUST to install this certificate. Any other input cancels the agent update: ").strip() != "TRUST":
        raise SystemExit("Certificate trust was not approved. Agent installation stopped; existing agent configuration was not replaced.")
    SYSTEM_CA_CERT.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(WEB_FILTER_CA_CERT, SYSTEM_CA_CERT)
    os.chmod(SYSTEM_CA_CERT, 0o644)
    _run_checked(["update-ca-certificates"], "Could not update the Linux system certificate store")
    _install_firefox_ca_policy()


def remove_web_filter_certificate():
    SYSTEM_CA_CERT.unlink(missing_ok=True)
    if FIREFOX_POLICY_PATH.exists():
        try:
            policy = json.loads(FIREFOX_POLICY_PATH.read_text(encoding="utf-8"))
            policies = policy.get("policies", {})
            certificates = policies.get("Certificates", {}) if isinstance(policies, dict) else {}
            installed_certs = certificates.get("Install", []) if isinstance(certificates, dict) else []
            if isinstance(installed_certs, list):
                certificates["Install"] = [item for item in installed_certs if item != str(SYSTEM_CA_CERT)]
                if not certificates["Install"]:
                    certificates.pop("Install", None)
                if not certificates:
                    policies.pop("Certificates", None)
            devices = policies.get("SecurityDevices", {}) if isinstance(policies, dict) else {}
            additions = devices.get("Add", {}) if isinstance(devices, dict) else {}
            if isinstance(additions, dict):
                installed_module = additions.get(FIREFOX_TRUST_MODULE_NAME)
                if isinstance(installed_module, str) and Path(installed_module).name == "p11-kit-trust.so":
                    additions.pop(FIREFOX_TRUST_MODULE_NAME, None)
                if not additions:
                    devices.pop("Add", None)
                if not devices:
                    policies.pop("SecurityDevices", None)
                if not policies:
                    policy.pop("policies", None)
                secure_write(FIREFOX_POLICY_PATH, json.dumps(policy, indent=2) + "\n", 0o644)
        except (OSError, json.JSONDecodeError, TypeError, AttributeError):
            print("Warning: Firefox policy file was left unchanged because it could not be safely read.", file=sys.stderr)
    if shutil.which("update-ca-certificates"):
        subprocess.run(["update-ca-certificates"], capture_output=True, text=True, timeout=30)


def _make_block_page(domain):
    safe_domain = html.escape(domain, quote=True)
    return ("<!doctype html><html lang='en'><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Website blocked by CyberShield</title>"
            "<style>body{margin:0;background:#071426;color:#f1f6ff;font:16px system-ui,sans-serif;display:grid;min-height:100vh;place-items:center}"
            "main{box-sizing:border-box;width:min(760px,92vw);padding:40px;border:1px solid #286082;border-radius:20px;background:#10253d}"
            ".tag{display:inline-block;border:1px solid #ef5676;color:#ff8197;border-radius:24px;padding:10px 16px}"
            "h1{color:#5bd6ff}a{color:#5bd6ff}</style><main><span class='tag'>CYBERSHIELD WEB FILTER</span>"
            "<h1>Website blocked by CyberShield</h1><p>Access to <strong>" + safe_domain +
            "</strong> was blocked by a policy set for this device.</p><p>If you think this block is incorrect, contact the person who manages this CyberShield policy.</p></main></html>")


def _make_warning_page(domain, token):
    safe_domain = html.escape(domain, quote=True)
    safe_token = html.escape(token, quote=True)
    return ("<!doctype html><html lang='en'><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Website warning from CyberShield</title>"
            "<style>body{margin:0;background:#071426;color:#f1f6ff;font:16px system-ui,sans-serif;display:grid;min-height:100vh;place-items:center}"
            "main{box-sizing:border-box;width:min(760px,92vw);padding:40px;border:1px solid #8a6723;border-radius:20px;background:#10253d}"
            ".tag{display:inline-block;border:1px solid #d6a644;color:#ffd479;border-radius:24px;padding:10px 16px}"
            "h1{color:#ffd479}p{line-height:1.6}button{border:0;border-radius:8px;padding:12px 18px;background:#f0b84b;color:#18202d;font-weight:700;cursor:pointer}a{color:#5bd6ff}</style>"
            "<main><span class='tag'>CYBERSHIELD WEB FILTER</span><h1>Website warning from CyberShield</h1>"
            "<p><strong>" + safe_domain + "</strong> matches a warning policy for this device. Review the address before continuing.</p>"
            "<form method='post' action='/__cybershield_continue'><input type='hidden' name='token' value='" + safe_token + "'>"
            "<button type='submit'>Continue to this site for 10 minutes</button></form>"
            "<p>CyberShield records the policy acknowledgement. It does not inspect page content.</p></main></html>")


def _active_continue_domains(revision=None, now=None):
    now = time.time() if now is None else now
    try:
        saved = json.loads(WEB_FILTER_CONTINUE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    if not isinstance(saved, dict):
        return set()
    # A continuation belongs to the exact policy revision that displayed its
    # warning. A policy edit (for example Warning -> Block) invalidates it.
    cleaned = {}
    for domain, record in saved.items():
        if not isinstance(domain, str) or not isinstance(record, dict):
            continue
        expiry = record.get("expires")
        saved_revision = record.get("revision")
        if isinstance(expiry, (int, float)) and expiry > now and isinstance(saved_revision, str):
            cleaned[domain.lower()] = {"expires": expiry, "revision": saved_revision}
    active = {domain for domain, record in cleaned.items()
              if revision is None or record["revision"] == revision}
    if len(cleaned) != len(saved):
        try:
            if cleaned:
                secure_write(WEB_FILTER_CONTINUE_PATH, json.dumps(cleaned, separators=(",", ":")))
            else:
                WEB_FILTER_CONTINUE_PATH.unlink(missing_ok=True)
        except OSError:
            pass
    return active


def _grant_temporary_allow(domain, revision):
    try:
        saved = json.loads(WEB_FILTER_CONTINUE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        saved = {}
    if not isinstance(saved, dict):
        saved = {}
    now = time.time()
    saved = {host: record for host, record in saved.items()
             if isinstance(host, str) and isinstance(record, dict)
             and isinstance(record.get("expires"), (int, float)) and record["expires"] > now
             and isinstance(record.get("revision"), str)}
    saved[domain] = {"expires": now + CONTINUE_SECONDS, "revision": revision}
    _remove_managed_hostname(domain)
    secure_write(WEB_FILTER_CONTINUE_PATH, json.dumps(saved, separators=(",", ":")))
    with BLOCK_PAGE_LOCK:
        BLOCK_PAGE_DOMAINS.discard(domain)
        BLOCK_PAGE_WARNING_DOMAINS.discard(domain)
    if shutil.which("resolvectl"):
        subprocess.run(["resolvectl", "flush-caches"], timeout=5, capture_output=True)


def _generate_block_page_certificate(domains):
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("OpenSSL is required to serve branded HTTPS block pages.")
    WEB_FILTER_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    extension_file = WEB_FILTER_DIR / "block-page.cnf"
    alt_names = "\n".join(f"DNS.{index}= {domain}" for index, domain in enumerate(domains, 1))
    extension_file.write_text(
        "[server]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName=@names\n[names]\n" + alt_names + "\n",
        encoding="utf-8",
    )
    os.chmod(extension_file, 0o600)
    csr = WEB_FILTER_DIR / "block-page.csr"
    _run_checked([openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(WEB_FILTER_LEAF_KEY),
                  "-out", str(csr), "-subj", "/CN=CyberShield Website Block Page"],
                 "Could not create the local block-page certificate")
    _run_checked([openssl, "x509", "-req", "-in", str(csr), "-CA", str(WEB_FILTER_CA_CERT), "-CAkey", str(WEB_FILTER_CA_KEY),
                  "-CAcreateserial", "-out", str(WEB_FILTER_LEAF_CERT), "-days", "365", "-sha256",
                  "-extfile", str(extension_file), "-extensions", "server"],
                 "Could not sign the local block-page certificate")
    os.chmod(WEB_FILTER_LEAF_KEY, 0o600)
    os.chmod(WEB_FILTER_LEAF_CERT, 0o644)
    csr.unlink(missing_ok=True)
    extension_file.unlink(missing_ok=True)


class _BlockPageHandler(__import__("http.server").server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        host = (urllib.parse.urlsplit("//" + self.headers.get("Host", "")).hostname or "").lower().rstrip(".")
        with BLOCK_PAGE_LOCK:
            blocked = host in BLOCK_PAGE_DOMAINS
            warning = host in BLOCK_PAGE_WARNING_DOMAINS
        if warning:
            token = secrets.token_urlsafe(32)
            with CONTINUE_TOKEN_LOCK:
                if len(CONTINUE_TOKENS) > 4096:
                    CONTINUE_TOKENS.clear()
                CONTINUE_TOKENS[token] = (host, BLOCK_PAGE_POLICY_REVISION, time.time() + CONTINUE_TOKEN_SECONDS)
            body = _make_warning_page(host, token).encode("utf-8")
            self.send_response(200)
        elif not blocked:
            body = b"CyberShield local web filter."
            self.send_response(404)
        else:
            body = _make_block_page(host).encode("utf-8")
            self.send_response(403)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        host = (urllib.parse.urlsplit("//" + self.headers.get("Host", "")).hostname or "").lower().rstrip(".")
        if urllib.parse.urlsplit(self.path).path != "/__cybershield_continue":
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            size = 0
        origin = urllib.parse.urlsplit(self.headers.get("Origin", ""))
        if size < 1 or size > 4096 or origin.hostname != host or origin.scheme not in {"http", "https"}:
            self.send_error(403)
            return
        try:
            form = urllib.parse.parse_qs(self.rfile.read(size).decode("utf-8", "strict"), max_num_fields=4)
        except (UnicodeDecodeError, ValueError):
            self.send_error(400)
            return
        token = form.get("token", [""])[0]
        with CONTINUE_TOKEN_LOCK:
            token_data = CONTINUE_TOKENS.pop(token, None)
        with BLOCK_PAGE_LOCK:
            is_warning = host in BLOCK_PAGE_WARNING_DOMAINS
            current_revision = BLOCK_PAGE_POLICY_REVISION
        if (not token_data or token_data[0] != host or token_data[1] != current_revision
                or token_data[2] < time.time() or not is_warning):
            self.send_error(403)
            return
        try:
            _grant_temporary_allow(host, token_data[1])
            body = ("<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
                    "<title>CyberShield warning acknowledged</title><main><h1>CyberShield warning acknowledged</h1><p>" + html.escape(host)
                    + " is allowed for 10 minutes.</p><p><a href='https://" + html.escape(host, quote=True) + "/' rel='noreferrer'>Open "
                    + html.escape(host) + "</a></p></main></html>").encode("utf-8")
            self.send_response(200)
        except (OSError, ValueError) as error:
            body = ("CyberShield could not save this temporary allow: " + html.escape(str(error))).encode("utf-8")
            self.send_response(500)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        return


def _start_block_page_servers(domains, warning_domains=(), revision=""):
    global BLOCK_PAGE_SERVERS, BLOCK_PAGE_DOMAINS, BLOCK_PAGE_WARNING_DOMAINS, BLOCK_PAGE_POLICY_REVISION, BLOCK_PAGE_CERT_DOMAINS, BLOCK_PAGE_LOADED_CERT_DOMAINS, BLOCK_PAGE_CERT_CHECK_AT
    served_domains = sorted(set(domains) | set(warning_domains))
    if not served_domains:
        with BLOCK_PAGE_LOCK:
            BLOCK_PAGE_DOMAINS = set()
            BLOCK_PAGE_WARNING_DOMAINS = set()
            BLOCK_PAGE_POLICY_REVISION = revision
        return
    cert_changed = (set(served_domains) != BLOCK_PAGE_CERT_DOMAINS
                    or not WEB_FILTER_LEAF_CERT.is_file()
                    or not WEB_FILTER_LEAF_KEY.is_file())
    now = time.monotonic()
    if not cert_changed and now >= BLOCK_PAGE_CERT_CHECK_AT:
        openssl = shutil.which("openssl")
        if not openssl:
            raise RuntimeError("OpenSSL is required to verify the local HTTPS block-page certificate.")
        check = subprocess.run([openssl, "x509", "-checkend", "2592000", "-noout", "-in", str(WEB_FILTER_LEAF_CERT)],
                               capture_output=True, text=True, timeout=10)
        cert_changed = check.returncode != 0
        BLOCK_PAGE_CERT_CHECK_AT = now + 6 * 60 * 60
    if cert_changed:
        _generate_block_page_certificate(served_domains)
        BLOCK_PAGE_CERT_DOMAINS = set(served_domains)
        BLOCK_PAGE_CERT_CHECK_AT = now + 6 * 60 * 60
    if not BLOCK_PAGE_SERVERS:
        class LocalThreadingHTTPServer(http.server.ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        class LocalIPv6ThreadingHTTPServer(LocalThreadingHTTPServer):
            address_family = socket.AF_INET6

        try:
            servers = []
            for server_class, address in ((LocalThreadingHTTPServer, "127.0.0.1"), (LocalIPv6ThreadingHTTPServer, "::1")):
                servers.append(server_class((address, 80), _BlockPageHandler))
                servers.append(server_class((address, 443), _BlockPageHandler))
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.load_cert_chain(str(WEB_FILTER_LEAF_CERT), str(WEB_FILTER_LEAF_KEY))
            for server in servers:
                if server.server_port == 443:
                    server.socket = tls_context.wrap_socket(server.socket, server_side=True)
        except OSError as error:
            for server in locals().get("servers", []):
                if server:
                    server.server_close()
            raise RuntimeError("Could not start CyberShield's local web-filter page on ports 80/443; another service may be using them: " + str(error)) from error
        BLOCK_PAGE_SERVERS = servers
        BLOCK_PAGE_LOADED_CERT_DOMAINS = set(served_domains)
        for server in BLOCK_PAGE_SERVERS:
            threading.Thread(target=server.serve_forever, name="cybershield-block-page", daemon=True).start()
    else:
        if BLOCK_PAGE_LOADED_CERT_DOMAINS != BLOCK_PAGE_CERT_DOMAINS:
            for server in BLOCK_PAGE_SERVERS:
                if getattr(server, "server_port", None) == 443:
                    server.socket.context.load_cert_chain(str(WEB_FILTER_LEAF_CERT), str(WEB_FILTER_LEAF_KEY))
            BLOCK_PAGE_LOADED_CERT_DOMAINS = set(BLOCK_PAGE_CERT_DOMAINS)
    temporary_allow = _active_continue_domains(revision=revision)
    with BLOCK_PAGE_LOCK:
        BLOCK_PAGE_POLICY_REVISION = revision
        BLOCK_PAGE_WARNING_DOMAINS = set(warning_domains) - temporary_allow
        BLOCK_PAGE_DOMAINS = set(domains) - temporary_allow


def install():
    admin_required()
    try:
        existing_token = TOKEN_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        existing_token = ""
    prompt = (
        "Paste the private device token (input is hidden; press Enter to reuse this device token): "
        if existing_token else "Paste the private device token (input is hidden): "
    )
    token = getpass.getpass(prompt).strip() or existing_token
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        raise SystemExit("The device token format is invalid. Copy the full token from CyberShield and try again.")
    trust_web_filter_certificate()
    INSTALL_DIR.mkdir(parents=True, exist_ok=True, mode=0o755)
    shutil.copy2(Path(__file__).resolve(), SCRIPT_PATH)
    os.chmod(SCRIPT_PATH, 0o755)
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(STATE_DIR, 0o700)
    secure_write(TOKEN_PATH, token)
    previous_state = {}
    try:
        previous_state = json.loads(STATE_PATH.read_text(encoding="utf-8")) if STATE_PATH.exists() else {}
    except (OSError, json.JSONDecodeError):
        previous_state = {}
    previous_state.setdefault("cursor", "")
    if "audit_offset" not in previous_state:
        try:
            audit_stat = AUDIT_LOG_PATH.stat()
            previous_state["audit_offset"] = audit_stat.st_size
            previous_state["audit_inode"] = audit_stat.st_ino
        except OSError:
            previous_state["audit_offset"] = 0
            previous_state["audit_inode"] = None
    secure_write(STATE_PATH, json.dumps(previous_state))
    unit = (
        "[Unit]\nDescription=CyberShield Linux security event agent\nAfter=network-online.target systemd-journald.service\nWants=network-online.target\n\n"
        "[Service]\nType=simple\nExecStart=" + sys.executable + " " + str(SCRIPT_PATH) + " --run\n"
        "Restart=always\nRestartSec=10\nUser=root\nNoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\n"
        "ReadWritePaths=" + str(STATE_DIR) + " /etc/hosts\nPrivateTmp=true\n\n[Install]\nWantedBy=multi-user.target\n"
    )
    secure_write(UNIT_PATH, unit, 0o644)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    # Restart even when already active so a replaced token is reloaded from disk.
    subprocess.run(["systemctl", "enable", "cybershield-agent.service"], check=True)
    subprocess.run(["systemctl", "restart", "cybershield-agent.service"], check=True)
    print("CyberShield Linux agent installed and started as a system service.")
    print("It sends selected SSH/sudo and Linux audit record types. Full messages, usernames, and command contents are not uploaded.")


def stop(uninstall=False):
    admin_required()
    subprocess.run(["systemctl", "disable", "--now", "cybershield-agent.service"], check=False)
    clear_managed_domain_blocks()
    if uninstall:
        remove_web_filter_certificate()
        UNIT_PATH.unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        shutil.rmtree(STATE_DIR, ignore_errors=True)
        shutil.rmtree(INSTALL_DIR, ignore_errors=True)
        print("CyberShield Linux agent and its local token were removed.")
    else:
        print("CyberShield Linux agent stopped. Run 'sudo systemctl start cybershield-agent' to restart it.")


def extract_ip(message):
    for candidate in IP_PATTERN.findall(message):
        try:
            address = ipaddress.ip_address(candidate)
            if not address.is_unspecified:
                return str(address)
        except ValueError:
            continue
    return None


def make_event(record):
    process = str(record.get("_COMM") or record.get("SYSLOG_IDENTIFIER") or "").lower()
    message = str(record.get("MESSAGE") or "")
    if not message or not any(name in process for name in ("sshd", "ssh", "sudo")):
        return None
    low = message.casefold()
    is_sudo = "sudo" in process or "sudo:" in low
    if "accepted " in low and " from " in low:
        event_id = 1001
    elif any(term in low for term in ("failed password", "authentication failure", "invalid user", "maximum authentication attempts")):
        event_id = 1003 if is_sudo else 1002
    elif is_sudo and "command=" in low:
        event_id = 1004
    elif is_sudo and "session opened" in low:
        event_id = 1005
    elif is_sudo and "session closed" in low:
        event_id = 1006
    else:
        return None
    source_ip = extract_ip(message)
    port = None
    port_match = re.search(r"\bport\s+(\d{1,5})\b", message, re.I)
    if port_match and int(port_match.group(1)) <= 65535:
        port = int(port_match.group(1))
    try:
        stamp = int(record.get("_SOURCE_REALTIME_TIMESTAMP") or record.get("__REALTIME_TIMESTAMP")) / 1_000_000
        event_time = dt.datetime.fromtimestamp(stamp, dt.timezone.utc).isoformat(timespec="seconds")
    except (TypeError, ValueError, OSError):
        return None
    cursor = str(record.get("__CURSOR") or "")
    if not cursor:
        return None
    record_id = hashlib.sha256(cursor.encode("utf-8")).hexdigest()
    return {"channel": "Linux/systemd journal", "event_id": event_id, "record_id": record_id,
            "event_time": event_time, "source_ip": source_ip, "source_port": port}


def read_records(cursor):
    command = ["journalctl", "--no-pager", "--output=json", "--quiet", "-n", "2000"]
    command += ["--after-cursor=" + cursor] if cursor else ["--since", "30 seconds ago"]
    result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=12)
    records = []
    for line in result.stdout.splitlines():
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def make_audit_event(line):
    """Convert one auditd record to a minimal, privacy-safe event envelope."""
    header = AUDIT_HEADER.match(line)
    if not header:
        return None
    raw_type = header.group("type")
    if raw_type.isdigit():
        event_id = int(raw_type)
        type_name = AUDIT_TYPE_NAMES.get(event_id, "AUDIT_RECORD")
    else:
        type_name = raw_type
        event_id = AUDIT_TYPE_IDS.get(type_name)
    if event_id is None or event_id not in AUDIT_TYPE_NAMES:
        return None
    try:
        stamp = float(header.group("time"))
        event_time = dt.datetime.fromtimestamp(stamp, dt.timezone.utc).isoformat(timespec="seconds")
    except (ValueError, OSError, OverflowError):
        return None
    source_ip = None
    address_match = re.search(r"\baddr=([^\s]+)", line)
    if address_match and address_match.group(1) not in ("?", "(null)", "-"):
        try:
            source_ip = str(ipaddress.ip_address(address_match.group(1)))
        except ValueError:
            source_ip = None
    serial = header.group("serial")
    digest = hashlib.sha256(line.encode("utf-8", errors="replace")).hexdigest()
    return {
        "channel": "Linux/auditd",
        "event_id": event_id,
        "record_id": f"{serial}:{digest[:48]}",
        "event_time": event_time,
        "source_ip": source_ip,
    }


def read_audit_records(state):
    """Read new complete audit.log lines; the byte cursor advances only after upload."""
    try:
        current_stat = AUDIT_LOG_PATH.stat()
        old_inode = state.get("audit_inode")
        offset = int(state.get("audit_offset", 0)) if old_inode is not None else current_stat.st_size
        next_state = {"audit_offset": offset, "audit_inode": current_stat.st_ino}
        events = []
        if old_inode is not None and old_inode != current_stat.st_ino:
            # auditd normally renames the previous file to audit.log.1 on rotation.
            rotated = AUDIT_LOG_PATH.with_name("audit.log.1")
            if rotated.exists() and rotated.stat().st_ino == old_inode:
                with rotated.open("rb") as handle:
                    handle.seek(min(offset, rotated.stat().st_size))
                    while True:
                        raw = handle.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8", errors="replace").strip()
                        event = make_audit_event(line)
                        if event:
                            events.append(event)
            offset = 0
        with AUDIT_LOG_PATH.open("rb") as handle:
            handle.seek(min(offset, current_stat.st_size))
            while True:
                start = handle.tell()
                raw = handle.readline()
                if not raw or not raw.endswith(b"\n"):
                    # Leave an unfinished record for the next poll.
                    next_state["audit_offset"] = start
                    break
                line = raw.decode("utf-8", errors="replace").strip()
                event = make_audit_event(line)
                if event:
                    events.append(event)
                next_state["audit_offset"] = handle.tell()
        return events, next_state, None
    except OSError as error:
        return [], state, str(error)


def send_batch(token, events, warnings):
    global CURRENT_POLICY_ACK
    payload = {"agent_version": VERSION, "warning_channels": warnings, "events": events}
    if CURRENT_POLICY_ACK:
        payload["policy_ack"] = CURRENT_POLICY_ACK
    body = json.dumps(payload, separators=(",", ":")).encode()
    request = urllib.request.Request(ENDPOINT, data=body, headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=20) as response:
        if response.status < 200 or response.status >= 300:
            raise RuntimeError("Server returned HTTP " + str(response.status))
        result = json.loads(response.read().decode("utf-8"))
    policy = result.get("policy") if isinstance(result, dict) else None
    CURRENT_POLICY_ACK = apply_domain_policy(policy)


def apply_domain_policy(policy):
    """Apply only validated exact hostnames in a clearly marked hosts-file block."""
    if not isinstance(policy, dict):
        return None
    revision = policy.get("revision")
    domains = policy.get("blocked_domains")
    warning_domains = policy.get("warning_domains", [])
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{24}", revision):
        return {"revision": str(revision or "")[:24], "status": "error", "error": "Invalid policy revision."}
    if not isinstance(domains, list) or len(domains) > 500:
        return {"revision": revision, "status": "error", "error": "Invalid or oversized domain policy."}
    if not isinstance(warning_domains, list) or len(warning_domains) > 500:
        return {"revision": revision, "status": "error", "error": "Invalid or oversized warning policy."}
    normalized = []
    normalized_warnings = []
    label_pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    for source, destination in ((domains, normalized), (warning_domains, normalized_warnings)):
        for value in source:
            if not isinstance(value, str) or len(value) > 253:
                return {"revision": revision, "status": "error", "error": "Invalid hostname in policy."}
            domain = value.lower().rstrip(".")
            labels = domain.split(".")
            if len(labels) < 2 or len(labels[-1]) < 2 or any(not label_pattern.fullmatch(label) for label in labels):
                return {"revision": revision, "status": "error", "error": "Invalid hostname in policy."}
            if domain not in destination:
                destination.append(domain)
    if set(normalized) & set(normalized_warnings):
        return {"revision": revision, "status": "error", "error": "A hostname cannot be both blocked and warned."}
    try:
        _start_block_page_servers(normalized, normalized_warnings, revision)
        temporary_allow = _active_continue_domains(revision=revision)
        managed_domains = sorted((set(normalized) | set(normalized_warnings)) - temporary_allow)
        original = HOSTS_PATH.read_text(encoding="utf-8")
        lines = original.splitlines()
        begin_positions = [index for index, line in enumerate(lines) if line.strip() == POLICY_BEGIN]
        end_positions = [index for index, line in enumerate(lines) if line.strip() == POLICY_END]
        if len(begin_positions) != len(end_positions) or len(begin_positions) > 1:
            raise RuntimeError("Managed hosts-file markers are inconsistent; file left unchanged.")
        if not begin_positions and not managed_domains:
            return {"revision": revision, "status": "applied", "error": ""}
        if begin_positions:
            start, end = begin_positions[0], end_positions[0]
            if end < start:
                raise RuntimeError("Managed hosts-file markers are inconsistent; file left unchanged.")
            lines = lines[:start] + lines[end + 1:]
        if managed_domains:
            lines.extend([""] if lines and lines[-1] else [])
            lines.append(POLICY_BEGIN)
            for domain in managed_domains:
                lines.append(f"127.0.0.1 {domain}")
                lines.append(f"::1 {domain}")
            lines.append(POLICY_END)
        updated = "\n".join(lines).rstrip("\n") + "\n"
        _write_hosts(original, updated)
        if shutil.which("resolvectl"):
            subprocess.run(["resolvectl", "flush-caches"], timeout=5, capture_output=True)
        return {"revision": revision, "status": "applied", "error": ""}
    except Exception as error:
        message = re.sub(r"[\x00-\x1f]+", " ", str(error)).strip()[:220]
        return {"revision": revision, "status": "error", "error": message or "Policy application failed."}


def clear_managed_domain_blocks():
    result = apply_domain_policy({"revision": "0" * 24, "blocked_domains": []})
    if result and result["status"] == "error":
        print("Warning: could not clear managed domain blocks: " + result["error"], file=sys.stderr)


def _write_hosts(original, updated):
    if updated == original:
        return
    file_stat = HOSTS_PATH.stat()
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n", dir=str(HOSTS_PATH.parent), delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(updated)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, stat.S_IMODE(file_stat.st_mode))
        try:
            os.chown(temporary, file_stat.st_uid, file_stat.st_gid)
        except (OSError, AttributeError):
            pass
        os.replace(temporary, HOSTS_PATH)
    except OSError as error:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
        if error.errno != errno.EROFS:
            raise
        # systemd ProtectSystem=strict can permit writes to /etc/hosts but not
        # creating a sibling temp file in /etc.
        try:
            with HOSTS_PATH.open("r+b") as handle:
                handle.write(updated.encode("utf-8"))
                handle.truncate()
                handle.flush()
                os.fsync(handle.fileno())
        except OSError:
            with HOSTS_PATH.open("wb") as handle:
                handle.write(original.encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            raise


def _remove_managed_hostname(domain):
    original = HOSTS_PATH.read_text(encoding="utf-8")
    lines = original.splitlines()
    starts = [index for index, line in enumerate(lines) if line.strip() == POLICY_BEGIN]
    ends = [index for index, line in enumerate(lines) if line.strip() == POLICY_END]
    if not starts or len(starts) != 1 or len(ends) != 1 or ends[0] < starts[0]:
        raise RuntimeError("CyberShield hosts-file markers are missing or inconsistent.")
    start, end = starts[0], ends[0]
    host_pattern = re.compile(r"^(?:127\.0\.0\.1|::1)\s+" + re.escape(domain) + r"\s*(?:#.*)?$", re.I)
    kept = [line for line in lines[start + 1:end] if not host_pattern.fullmatch(line.strip())]
    lines = lines[:start + 1] + kept + lines[end:]
    updated = "\n".join(lines).rstrip("\n") + "\n"
    _write_hosts(original, updated)
    if shutil.which("resolvectl"):
        subprocess.run(["resolvectl", "flush-caches"], timeout=5, capture_output=True)


def run():
    global CURRENT_POLICY_ACK
    admin_required()
    if not TOKEN_PATH.is_file():
        raise SystemExit("Device token is missing. Reinstall the agent from CyberShield.")
    token = TOKEN_PATH.read_text(encoding="utf-8").strip()
    state = json.loads(STATE_PATH.read_text(encoding="utf-8")) if STATE_PATH.exists() else {"cursor": ""}
    CURRENT_POLICY_ACK = state.get("policy_ack") if isinstance(state.get("policy_ack"), dict) else None
    cursor = state.get("cursor", "")
    print("CyberShield Linux agent running. Press Ctrl+C to stop the foreground process.")
    while True:
        records = []
        warnings = []
        try:
            records = read_records(cursor)
        except (OSError, subprocess.SubprocessError) as error:
            warnings.append("systemd-journal")
            print("Warning: journal read failed: " + str(error), file=sys.stderr)
        events = [event for record in records if (event := make_event(record)) is not None]
        next_cursor = str(records[-1].get("__CURSOR") or cursor) if records else cursor
        audit_events, next_audit_state, audit_error = read_audit_records(state)
        if audit_error:
            warnings.append("audit-log")
            print("Warning: audit log read failed: " + audit_error, file=sys.stderr)
        events.extend(audit_events)
        try:
            if events:
                for start in range(0, len(events), 2000):
                    send_batch(token, events[start:start + 2000], warnings)
            else:
                send_batch(token, [], warnings)
            cursor = next_cursor
            state.update(next_audit_state)
            state["cursor"] = cursor
            state["policy_ack"] = CURRENT_POLICY_ACK
            secure_write(STATE_PATH, json.dumps(state))
            print(f"Sent {len(events)} selected event record(s); check-in successful.")
        except (OSError, urllib.error.URLError, urllib.error.HTTPError, RuntimeError) as error:
            print("CyberShield check-in failed; event cursor was not advanced: " + str(error), file=sys.stderr)
        time.sleep(15)


def main():
    require_linux()
    parser = argparse.ArgumentParser(description="CyberShield Linux security event agent")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--install", action="store_true")
    group.add_argument("--run", action="store_true")
    group.add_argument("--stop", action="store_true")
    group.add_argument("--uninstall", action="store_true")
    args = parser.parse_args()
    if args.install: install()
    elif args.run: run()
    elif args.stop: stop()
    else: stop(uninstall=True)


if __name__ == "__main__":
    main()
