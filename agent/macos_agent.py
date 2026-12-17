#!/usr/bin/env python3
"""CyberShield macOS Unified Log and OpenBSM audit metadata collector."""
import argparse
import csv
import datetime as dt
import getpass
import hashlib
import html
import http.server
import ipaddress
import json
import os
import plistlib
from pathlib import Path
import pwd
import re
import secrets
import select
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
VERSION = "1.6.0"
APP_DIR = Path("/Library/Application Support/CyberShield")
SCRIPT_PATH = APP_DIR / "macos_agent.py"
TOKEN_PATH = APP_DIR / "device-token"
STATE_PATH = APP_DIR / "state.json"
LOG_DIR = APP_DIR / "logs"
PLIST_PATH = Path("/Library/LaunchDaemons/com.cybershield.agent.plist")
HOSTS_PATH = Path("/etc/hosts")
POLICY_BEGIN = "# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY"
POLICY_END = "# END CYBERSHIELD DOMAIN BLOCK POLICY"
WEB_FILTER_DIR = APP_DIR / "web-filter"
WEB_FILTER_CA_KEY = WEB_FILTER_DIR / "root-ca.key"
WEB_FILTER_CA_CERT = WEB_FILTER_DIR / "root-ca.crt"
WEB_FILTER_LEAF_KEY = WEB_FILTER_DIR / "block-page.key"
WEB_FILTER_LEAF_CERT = WEB_FILTER_DIR / "block-page.crt"
WEB_FILTER_CONTINUE_PATH = WEB_FILTER_DIR / "continue.json"
SYSTEM_KEYCHAIN = Path("/Library/Keychains/System.keychain")
BLOCK_PAGE_SERVERS = []
BLOCK_PAGE_DOMAINS = set()
BLOCK_PAGE_WARNING_DOMAINS = set()
BLOCK_PAGE_POLICY_REVISION = ""
BLOCK_PAGE_CERT_DOMAINS = set()
BLOCK_PAGE_LOCK = threading.RLock()
CONTINUE_TOKENS = {}
CONTINUE_TOKEN_LOCK = threading.Lock()
CONTINUE_SECONDS = 10 * 60
CONTINUE_TOKEN_SECONDS = 5 * 60
AUDITPIPE_PATH = "/dev/auditpipe"
PRAUDIT_PATH = "/usr/sbin/praudit"
IP_PATTERN = re.compile(r"(?<![\w:])(?:\d{1,3}\.){3}\d{1,3}(?!\d)|(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
MAX_PENDING_EVENTS = 10000


def require_macos():
    if sys.platform != "darwin":
        raise SystemExit("This agent runs on macOS only.")


def admin_required():
    if os.geteuid() != 0:
        raise SystemExit("Run this command with sudo. OpenBSM audit records require a system LaunchDaemon.")


def secure_write(path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    os.chmod(temporary, mode)
    temporary.replace(path)
    os.chmod(path, mode)


def launchctl(*args, check=False):
    return subprocess.run(["launchctl", *args], check=check, capture_output=True, text=True)


def _run_checked(command, message):
    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    if result.returncode:
        detail = (result.stderr or result.stdout or "command failed").strip()[-500:]
        raise RuntimeError(message + ": " + detail)
    return result


def _ensure_web_filter_ca():
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("OpenSSL is required for CyberShield branded web-filter pages.")
    WEB_FILTER_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(WEB_FILTER_DIR, 0o700)
    if WEB_FILTER_CA_KEY.is_file() and WEB_FILTER_CA_CERT.is_file():
        os.chmod(WEB_FILTER_CA_KEY, 0o600)
        return
    config = WEB_FILTER_DIR / "root-ca.cnf"
    config.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=CyberShield Web Filter Root\n"
        "[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )
    os.chmod(config, 0o600)
    try:
        _run_checked([openssl, "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", str(WEB_FILTER_CA_KEY),
                      "-out", str(WEB_FILTER_CA_CERT), "-days", "3650", "-sha256", "-config", str(config)],
                     "Could not create CyberShield's local certificate")
    finally:
        config.unlink(missing_ok=True)
    os.chmod(WEB_FILTER_CA_KEY, 0o600)
    os.chmod(WEB_FILTER_CA_CERT, 0o644)


def trust_web_filter_certificate():
    _ensure_web_filter_ca()
    security = shutil.which("security")
    if not security:
        raise RuntimeError("macOS Keychain tools are required to trust the local CyberShield block-page certificate.")
    existing = subprocess.run([security, "find-certificate", "-c", "CyberShield Web Filter Root", "-p", str(SYSTEM_KEYCHAIN)],
                              capture_output=True, text=True, timeout=15)
    if existing.returncode == 0:
        try:
            system_der = ssl.PEM_cert_to_DER_cert(existing.stdout)
            local_der = ssl.PEM_cert_to_DER_cert(WEB_FILTER_CA_CERT.read_text(encoding="ascii"))
        except (ValueError, OSError):
            system_der = local_der = None
        if system_der and local_der and system_der == local_der:
            return
        raise RuntimeError("A different certificate already uses the CyberShield Web Filter Root name in the System Keychain. Remove that old CyberShield certificate before reinstalling.")
    print("CyberShield uses a local certificate only to display block and warning notices for policy-listed hostnames.")
    print("The agent does not forward website traffic or upload page content.")
    print("Certificate SHA-256:", hashlib.sha256(WEB_FILTER_CA_CERT.read_bytes()).hexdigest().upper())
    if getpass.getpass("Type TRUST to add this certificate to the macOS System Keychain: ").strip() != "TRUST":
        raise SystemExit("Certificate trust was not approved; web-filter page setup was cancelled.")
    _run_checked([security, "add-trusted-cert", "-d", "-r", "trustRoot", "-k", str(SYSTEM_KEYCHAIN), str(WEB_FILTER_CA_CERT)],
                 "Could not add the CyberShield certificate to the macOS System Keychain")


def remove_web_filter_certificate():
    security = shutil.which("security")
    if security and WEB_FILTER_CA_CERT.is_file():
        try:
            der = ssl.PEM_cert_to_DER_cert(WEB_FILTER_CA_CERT.read_text(encoding="ascii"))
            fingerprint = hashlib.sha1(der).hexdigest().upper()
        except (ValueError, OSError):
            fingerprint = ""
        if not fingerprint:
            return
        result = subprocess.run([security, "delete-certificate", "-Z", fingerprint, str(SYSTEM_KEYCHAIN)],
                                capture_output=True, text=True, timeout=15)
        if result.returncode and "could not be found" not in (result.stderr or "").casefold():
            print("Warning: could not remove CyberShield's trusted certificate: " + (result.stderr or "").strip(), file=sys.stderr)


def _make_block_page(domain):
    safe_domain = html.escape(domain, quote=True)
    return ("<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Website blocked by CyberShield</title><style>body{margin:0;background:#071426;color:#f1f6ff;font:16px system-ui,sans-serif;display:grid;min-height:100vh;place-items:center}"
            "main{box-sizing:border-box;width:min(760px,92vw);padding:40px;border:1px solid #286082;border-radius:20px;background:#10253d}"
            ".tag{display:inline-block;border:1px solid #ef5676;color:#ff8197;border-radius:24px;padding:10px 16px}h1{color:#5bd6ff}p{line-height:1.6}a{color:#5bd6ff}</style>"
            "<main><span class='tag'>CYBERSHIELD WEB FILTER</span><h1>Website blocked by CyberShield</h1><p>Access to <strong>" + safe_domain +
            "</strong> was blocked by a policy set for this device.</p><p>If you think this block is incorrect, contact the person who manages this CyberShield policy.</p></main></html>")


def _make_warning_page(domain, token):
    safe_domain = html.escape(domain, quote=True)
    safe_token = html.escape(token, quote=True)
    return ("<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Website warning from CyberShield</title><style>body{margin:0;background:#071426;color:#f1f6ff;font:16px system-ui,sans-serif;display:grid;min-height:100vh;place-items:center}"
            "main{box-sizing:border-box;width:min(760px,92vw);padding:40px;border:1px solid #8a6723;border-radius:20px;background:#10253d}"
            ".tag{display:inline-block;border:1px solid #d6a644;color:#ffd479;border-radius:24px;padding:10px 16px}h1{color:#ffd479}p{line-height:1.6}"
            "button{border:0;border-radius:8px;padding:12px 18px;background:#f0b84b;color:#18202d;font-weight:700;cursor:pointer}</style>"
            "<main><span class='tag'>CYBERSHIELD WEB FILTER</span><h1>Website warning from CyberShield</h1><p><strong>" + safe_domain +
            "</strong> matches a warning policy for this device. Review the address before continuing.</p><form method='post' action='/__cybershield_continue'>"
            "<input type='hidden' name='token' value='" + safe_token + "'><button type='submit'>Continue to this site for 10 minutes</button></form>"
            "<p>CyberShield records the policy acknowledgement. It does not inspect page content.</p></main></html>")


def _active_continue_domains(revision=None, now=None):
    now = time.time() if now is None else now
    try:
        saved = json.loads(WEB_FILTER_CONTINUE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    if not isinstance(saved, dict):
        return set()
    cleaned = {}
    for domain, record in saved.items():
        if not isinstance(domain, str) or not isinstance(record, dict):
            continue
        expiry, saved_revision = record.get("expires"), record.get("revision")
        if isinstance(expiry, (int, float)) and expiry > now and isinstance(saved_revision, str):
            cleaned[domain.lower()] = {"expires": expiry, "revision": saved_revision}
    if len(cleaned) != len(saved):
        try:
            if cleaned:
                secure_write(WEB_FILTER_CONTINUE_PATH, json.dumps(cleaned, separators=(",", ":")))
            else:
                WEB_FILTER_CONTINUE_PATH.unlink(missing_ok=True)
        except OSError:
            pass
    return {domain for domain, record in cleaned.items() if revision is None or record["revision"] == revision}


def _remove_managed_hostname(domain):
    original = HOSTS_PATH.read_text(encoding="utf-8")
    lines = original.splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == POLICY_BEGIN]
    ends = [i for i, line in enumerate(lines) if line.strip() == POLICY_END]
    if len(starts) != 1 or len(ends) != 1 or ends[0] < starts[0]:
        raise RuntimeError("CyberShield hosts-file markers are missing or inconsistent.")
    body = lines[starts[0] + 1:ends[0]]
    body = [line for line in body if not re.match(r"^(?:127\.0\.0\.1|::1)\s+" + re.escape(domain) + r"(?:\s|$)", line, re.I)]
    updated = lines[:starts[0] + 1] + body + lines[ends[0]:]
    content = "\n".join(updated).rstrip("\n") + "\n"
    if content != original:
        _atomic_write_hosts(original, content)


def _atomic_write_hosts(original, updated):
    file_stat = HOSTS_PATH.stat()
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n", dir=str(HOSTS_PATH.parent), delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(updated)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, stat.S_IMODE(file_stat.st_mode))
        chown = getattr(os, "chown", None)
        if chown:
            try:
                chown(temporary, file_stat.st_uid, file_stat.st_gid)
            except OSError:
                pass
        os.replace(temporary, HOSTS_PATH)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _grant_temporary_allow(domain, revision):
    try:
        saved = json.loads(WEB_FILTER_CONTINUE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        saved = {}
    if not isinstance(saved, dict):
        saved = {}
    now = time.time()
    saved = {host: item for host, item in saved.items() if isinstance(host, str) and isinstance(item, dict)
             and isinstance(item.get("expires"), (int, float)) and item["expires"] > now and isinstance(item.get("revision"), str)}
    saved[domain] = {"expires": now + CONTINUE_SECONDS, "revision": revision}
    _remove_managed_hostname(domain)
    secure_write(WEB_FILTER_CONTINUE_PATH, json.dumps(saved, separators=(",", ":")))
    with BLOCK_PAGE_LOCK:
        BLOCK_PAGE_DOMAINS.discard(domain)
        BLOCK_PAGE_WARNING_DOMAINS.discard(domain)
    subprocess.run(["dscacheutil", "-flushcache"], capture_output=True, timeout=5)
    subprocess.run(["killall", "-HUP", "mDNSResponder"], capture_output=True, timeout=5)


class _BlockPageHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        host = (urllib.parse.urlsplit("//" + self.headers.get("Host", "")).hostname or "").lower().rstrip(".")
        with BLOCK_PAGE_LOCK:
            blocked, warning = host in BLOCK_PAGE_DOMAINS, host in BLOCK_PAGE_WARNING_DOMAINS
            revision = BLOCK_PAGE_POLICY_REVISION
        if warning:
            token = secrets.token_urlsafe(32)
            with CONTINUE_TOKEN_LOCK:
                if len(CONTINUE_TOKENS) > 4096:
                    CONTINUE_TOKENS.clear()
                CONTINUE_TOKENS[token] = (host, revision, time.time() + CONTINUE_TOKEN_SECONDS)
            status, body = 200, _make_warning_page(host, token).encode()
        elif blocked:
            status, body = 403, _make_block_page(host).encode()
        else:
            status, body = 404, b"CyberShield local web filter."
        self.send_response(status)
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
        if size < 1 or size > 4096 or (origin.hostname or "").lower().rstrip(".") != host or origin.scheme not in {"http", "https"}:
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
            is_warning, revision = host in BLOCK_PAGE_WARNING_DOMAINS, BLOCK_PAGE_POLICY_REVISION
        if not token_data or token_data[0] != host or token_data[1] != revision or token_data[2] < time.time() or not is_warning:
            self.send_error(403)
            return
        try:
            _grant_temporary_allow(host, revision)
            body = ("<!doctype html><html><meta charset='utf-8'><title>CyberShield warning acknowledged</title><main><h1>CyberShield warning acknowledged</h1><p>" +
                    html.escape(host) + " is allowed for 10 minutes.</p><p>Revisit the address to continue.</p></main></html>").encode()
            status = 200
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            body, status = ("CyberShield could not save the temporary allow: " + html.escape(str(error))).encode(), 500
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        return


def _generate_leaf_certificate(domains):
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("OpenSSL is required for CyberShield branded web-filter pages.")
    names = "\n".join(f"DNS.{i}= {domain}" for i, domain in enumerate(domains, 1))
    config = WEB_FILTER_DIR / "leaf.cnf"
    config.write_text("[server]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                      "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nsubjectAltName=@names\n[names]\n" + names + "\n", encoding="utf-8")
    os.chmod(config, 0o600)
    csr = WEB_FILTER_DIR / "block-page.csr"
    try:
        _run_checked([openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(WEB_FILTER_LEAF_KEY),
                      "-out", str(csr), "-subj", "/CN=CyberShield Website Block Page"], "Could not create the local block-page certificate")
        _run_checked([openssl, "x509", "-req", "-in", str(csr), "-CA", str(WEB_FILTER_CA_CERT), "-CAkey", str(WEB_FILTER_CA_KEY),
                      "-CAcreateserial", "-out", str(WEB_FILTER_LEAF_CERT), "-days", "365", "-sha256", "-extfile", str(config), "-extensions", "server"],
                     "Could not sign the local block-page certificate")
    finally:
        config.unlink(missing_ok=True)
        csr.unlink(missing_ok=True)
    os.chmod(WEB_FILTER_LEAF_KEY, 0o600)
    os.chmod(WEB_FILTER_LEAF_CERT, 0o644)


def _stop_block_page_servers():
    global BLOCK_PAGE_SERVERS
    servers, BLOCK_PAGE_SERVERS = BLOCK_PAGE_SERVERS, []
    for server in servers:
        server.shutdown()
        server.server_close()


def _start_block_page_servers(domains, warning_domains=(), revision=""):
    global BLOCK_PAGE_SERVERS, BLOCK_PAGE_DOMAINS, BLOCK_PAGE_WARNING_DOMAINS, BLOCK_PAGE_POLICY_REVISION, BLOCK_PAGE_CERT_DOMAINS
    served = sorted(set(domains) | set(warning_domains))
    if not served:
        with BLOCK_PAGE_LOCK:
            BLOCK_PAGE_DOMAINS = set()
            BLOCK_PAGE_WARNING_DOMAINS = set()
            BLOCK_PAGE_POLICY_REVISION = revision
        _stop_block_page_servers()
        return
    _ensure_web_filter_ca()
    if set(served) != BLOCK_PAGE_CERT_DOMAINS or not WEB_FILTER_LEAF_CERT.is_file() or not WEB_FILTER_LEAF_KEY.is_file():
        _generate_leaf_certificate(served)
        BLOCK_PAGE_CERT_DOMAINS = set(served)
    if not BLOCK_PAGE_SERVERS:
        class LocalHTTPServer(http.server.ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True
        servers = []
        try:
            for address, family in (("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)):
                server_class = type("LocalIPv6HTTPServer" if family == socket.AF_INET6 else "LocalHTTPServer", (LocalHTTPServer,), {"address_family": family})
                for port in (80, 443):
                    try:
                        server = server_class((address, port), _BlockPageHandler)
                    except OSError:
                        if family == socket.AF_INET6:
                            continue
                        raise
                    servers.append(server)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(WEB_FILTER_LEAF_CERT), str(WEB_FILTER_LEAF_KEY))
            for server in servers:
                if server.server_port == 443:
                    server.socket = context.wrap_socket(server.socket, server_side=True)
        except OSError as error:
            for server in servers:
                server.server_close()
            raise RuntimeError("Could not start CyberShield's local web-filter page on ports 80/443: " + str(error)) from error
        BLOCK_PAGE_SERVERS = servers
        for server in BLOCK_PAGE_SERVERS:
            threading.Thread(target=server.serve_forever, name="cybershield-block-page", daemon=True).start()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(WEB_FILTER_LEAF_CERT), str(WEB_FILTER_LEAF_KEY))
        for server in BLOCK_PAGE_SERVERS:
            if server.server_port == 443:
                server.socket.context.load_cert_chain(str(WEB_FILTER_LEAF_CERT), str(WEB_FILTER_LEAF_KEY))
    continued = _active_continue_domains(revision=revision)
    with BLOCK_PAGE_LOCK:
        BLOCK_PAGE_POLICY_REVISION = revision
        BLOCK_PAGE_DOMAINS = set(domains) - continued
        BLOCK_PAGE_WARNING_DOMAINS = set(warning_domains) - continued


def install():
    admin_required()
    old_token = ""
    try:
        old_token = TOKEN_PATH.read_text(encoding="utf-8").strip() if TOKEN_PATH.is_file() else ""
    except OSError:
        old_token = ""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        try:
            old_home = Path(pwd.getpwnam(sudo_user).pw_dir)
            old_app_dir = old_home / "Library" / "Application Support" / "CyberShield"
            legacy_token_path = old_app_dir / "device-token"
            if legacy_token_path.is_file():
                old_token = legacy_token_path.read_text(encoding="utf-8").strip()
            old_plist = old_home / "Library" / "LaunchAgents" / "com.cybershield.agent.plist"
            if old_plist.exists():
                launchctl("bootout", f"gui/{pwd.getpwnam(sudo_user).pw_uid}", str(old_plist))
                old_plist.unlink(missing_ok=True)
            if old_app_dir.exists():
                shutil.rmtree(old_app_dir, ignore_errors=True)
        except (KeyError, OSError):
            pass
    prompt = ("Paste the private device token (input is hidden; press Enter to reuse this Mac's existing token): "
              if old_token else "Paste the private device token (input is hidden): ")
    token = getpass.getpass(prompt).strip() or old_token
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        raise SystemExit("The device token format is invalid. Copy the full token from CyberShield and try again.")
    trust_web_filter_certificate()
    APP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    LOG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    shutil.copy2(Path(__file__).resolve(), SCRIPT_PATH)
    os.chmod(SCRIPT_PATH, 0o700)
    secure_write(TOKEN_PATH, token)
    try:
        old_state = json.loads(STATE_PATH.read_text(encoding="utf-8")) if STATE_PATH.exists() else {}
    except (OSError, json.JSONDecodeError):
        old_state = {}
    secure_write(STATE_PATH, json.dumps({
        "seen": old_state.get("seen", []) if isinstance(old_state.get("seen", []), list) else [],
        "policy_ack": old_state.get("policy_ack") if isinstance(old_state.get("policy_ack"), dict) else None,
    }))
    PLIST_PATH.parent.mkdir(parents=True, exist_ok=True)
    plist = {
        "Label": "com.cybershield.agent",
        "ProgramArguments": [sys.executable, str(SCRIPT_PATH), "--run"],
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardOutPath": str(LOG_DIR / "agent.log"),
        "StandardErrorPath": str(LOG_DIR / "agent-error.log"),
    }
    PLIST_PATH.write_bytes(plistlib.dumps(plist))
    os.chmod(PLIST_PATH, 0o600)
    launchctl("bootout", "system", str(PLIST_PATH))
    result = launchctl("bootstrap", "system", str(PLIST_PATH))
    if result.returncode:
        raise SystemExit("macOS could not start the LaunchDaemon: " + result.stderr.strip())
    print("CyberShield macOS system agent installed and started.")
    print("It reads selected SSH/sudo Unified Log events and OpenBSM audit event IDs when the OS exposes them. Raw log messages and usernames are not uploaded.")


def stop(uninstall=False):
    admin_required()
    launchctl("bootout", "system", str(PLIST_PATH))
    clear_managed_domain_blocks()
    if uninstall:
        remove_web_filter_certificate()
        PLIST_PATH.unlink(missing_ok=True)
        shutil.rmtree(APP_DIR, ignore_errors=True)
        print("CyberShield macOS agent and its local token were removed.")
    else:
        print("CyberShield macOS agent stopped. Run its installer again to start it.")


def start():
    admin_required()
    if not PLIST_PATH.is_file():
        raise SystemExit("The CyberShield system LaunchDaemon is not installed. Run the installer from the Agents page first.")
    result = launchctl("bootstrap", "system", str(PLIST_PATH))
    if result.returncode:
        raise SystemExit("macOS could not start the LaunchDaemon: " + result.stderr.strip())
    print("CyberShield macOS system agent started. Refresh the Agents page in 15–30 seconds to check Online status.")


def extract_ip(message):
    for candidate in IP_PATTERN.findall(message):
        try:
            address = ipaddress.ip_address(candidate)
            if not address.is_unspecified:
                return str(address)
        except ValueError:
            continue
    return None


def records_from_json(output):
    try:
        parsed = json.loads(output)
        return parsed if isinstance(parsed, list) else [parsed] if isinstance(parsed, dict) else []
    except json.JSONDecodeError:
        records = []
        for line in output.splitlines():
            try:
                item = json.loads(line)
                if isinstance(item, dict): records.append(item)
            except json.JSONDecodeError:
                continue
        return records


def parse_timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def make_event(record):
    process = str(record.get("process") or record.get("processImagePath") or "").rsplit("/", 1)[-1].lower()
    message = str(record.get("eventMessage") or record.get("message") or "")
    if not message or not any(name in process for name in ("sshd", "ssh", "sudo")):
        return None
    low = message.casefold()
    is_sudo = "sudo" in process or "sudo" in low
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
    stamp = parse_timestamp(record.get("timestamp") or record.get("time"))
    if not stamp:
        return None
    source_ip = extract_ip(message)
    port_match = re.search(r"\bport\s+(\d{1,5})\b", message, re.I)
    port = int(port_match.group(1)) if port_match and int(port_match.group(1)) <= 65535 else None
    # The hash is only a local deduplication key; the source message itself is never uploaded.
    record_id = hashlib.sha256((stamp.isoformat() + process + message).encode("utf-8", "replace")).hexdigest()
    return {"channel": "macOS/Unified Log", "event_id": event_id, "record_id": record_id,
            "event_time": stamp.isoformat(timespec="seconds"), "source_ip": source_ip, "source_port": port}


def collect(since=None):
    # Use a persisted checkpoint so a brief service/API outage does not lose
    # Unified Log records. Keep a small overlap; stable event IDs deduplicate it.
    predicate = 'process CONTAINS[c] "sshd" OR process == "sudo"'
    command = ["/usr/bin/log", "show", "--style", "json", "--info", "--predicate", predicate]
    checkpoint = parse_timestamp(since)
    if checkpoint:
        start = max(checkpoint - dt.timedelta(seconds=5), dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=24))
        command.extend(("--start", start.astimezone().strftime("%Y-%m-%d %H:%M:%S")))
    else:
        command.extend(("--last", "45s"))
    result = subprocess.run(command,
                            check=True, capture_output=True, text=True, timeout=20)
    return records_from_json(result.stdout)


def merge_pending_events(pending, new_events, limit=MAX_PENDING_EVENTS):
    """Merge retryable event envelopes while preserving order and bounding state."""
    merged = []
    keys = set()
    for event in (*pending, *new_events):
        if not isinstance(event, dict):
            continue
        channel = event.get("channel")
        record_id = event.get("record_id")
        if not isinstance(channel, str) or not isinstance(record_id, str):
            continue
        key = (channel.casefold(), record_id)
        if key in keys:
            continue
        keys.add(key)
        if len(merged) < limit:
            merged.append(event)
    return merged, len(keys) > len(merged)


def audit_event_names():
    """Read the event-name catalog shipped by this Mac instead of assuming IDs."""
    names = {}
    try:
        for line in Path("/etc/security/audit_event").read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":", 3)
            if len(parts) >= 3 and parts[0].isdigit():
                names[int(parts[0])] = parts[1]
    except OSError:
        pass
    return names


def parse_bsm_line(line, event_names):
    """Parse one praudit raw record; do not forward its tokens or raw text."""
    try:
        fields = next(csv.reader([line], delimiter=","))
        if len(fields) < 6 or fields[0] != "20":
            return None
        event_id = int(fields[3])
        stamp = dt.datetime.fromtimestamp(float(fields[5]), tz=dt.timezone.utc)
    except (ValueError, IndexError, OverflowError, OSError, csv.Error):
        return None
    if not 0 <= event_id <= 65535:
        return None
    digest = hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()
    return {"channel": "macOS/OpenBSM Audit", "event_id": event_id,
            "event_name": event_names.get(event_id, f"OpenBSM event {event_id}"),
            "record_id": digest, "event_time": stamp.isoformat(timespec="seconds")}


def open_auditpipe():
    if not Path(AUDITPIPE_PATH).exists() or not Path(PRAUDIT_PATH).exists():
        return None
    try:
        return subprocess.Popen([PRAUDIT_PATH, "-l", "-r", AUDITPIPE_PATH],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                bufsize=0)
    except OSError:
        return None


def collect_bsm(auditpipe, event_names, max_records=2000):
    if auditpipe is None or auditpipe.stdout is None or auditpipe.poll() is not None:
        return [], False
    if max_records <= 0:
        return [], True
    records = []
    pending = getattr(auditpipe, "_cybershield_pending", b"")
    stream_ended = False
    try:
        while len(records) < min(max_records, 2000):
            newline = pending.find(b"\n")
            if newline >= 0:
                raw_line, pending = pending[:newline], pending[newline + 1:]
                event = parse_bsm_line(raw_line.decode("utf-8", errors="replace").strip(), event_names)
                if event:
                    records.append(event)
                continue
            readable, _, _ = select.select([auditpipe.stdout], [], [], 0)
            if not readable:
                break
            chunk = os.read(auditpipe.stdout.fileno(), 65536)
            if not chunk:
                stream_ended = True
                break
            pending += chunk
            # Prevent a corrupt/non-record stream from growing memory without bound.
            if len(pending) > 1024 * 1024:
                pending = pending[-65536:]
    except (OSError, ValueError):
        auditpipe._cybershield_pending = pending
        return records, False
    auditpipe._cybershield_pending = pending
    return records, not stream_ended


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
    normalized, normalized_warnings = [], []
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
        continued = _active_continue_domains(revision=revision)
        managed_domains = sorted((set(normalized) | set(normalized_warnings)) - continued)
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
                # :: is the IPv6 unspecified address, not the local loopback.
                # Browsers must connect to ::1 so the branded page listener receives the request.
                lines.append(f"::1 {domain}")
            lines.append(POLICY_END)
        updated = "\n".join(lines).rstrip("\n") + "\n"
        if updated != original:
            _atomic_write_hosts(original, updated)
        subprocess.run(["dscacheutil", "-flushcache"], timeout=5, capture_output=True)
        subprocess.run(["killall", "-HUP", "mDNSResponder"], timeout=5, capture_output=True)
        return {"revision": revision, "status": "applied", "error": ""}
    except Exception as error:
        message = re.sub(r"[\x00-\x1f]+", " ", str(error)).strip()[:220]
        return {"revision": revision, "status": "error", "error": message or "Policy application failed."}


def clear_managed_domain_blocks():
    result = apply_domain_policy({"revision": "0" * 24, "blocked_domains": [], "warning_domains": []})
    if result and result["status"] == "error":
        print("Warning: could not clear managed domain blocks: " + result["error"], file=sys.stderr)


def run():
    global CURRENT_POLICY_ACK
    if not TOKEN_PATH.is_file():
        raise SystemExit("Device token is missing. Reinstall the agent from CyberShield.")
    token = TOKEN_PATH.read_text(encoding="utf-8").strip()
    try:
        state = json.loads(STATE_PATH.read_text(encoding="utf-8")) if STATE_PATH.exists() else {}
        if not isinstance(state, dict):
            state = {}
    except (OSError, json.JSONDecodeError):
        state = {}
    CURRENT_POLICY_ACK = state.get("policy_ack") if isinstance(state.get("policy_ack"), dict) else None
    seen_list = state.get("seen", [])
    seen_list = [item for item in seen_list if isinstance(item, str)] if isinstance(seen_list, list) else []
    seen = set(seen_list)
    pending = state.get("pending_events", [])
    pending = pending if isinstance(pending, list) else []
    event_names = audit_event_names()
    auditpipe = open_auditpipe()
    print("CyberShield macOS agent running. Press Ctrl+C to stop the foreground process.")
    while True:
        warnings = []
        next_checkpoint = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        unified_read_ok = False
        try:
            records = collect(state.get("unified_checkpoint"))
            unified_read_ok = True
            events = []
            for record in records:
                event = record if record.get("channel") == "macOS/OpenBSM Audit" else make_event(record)
                if event and event["record_id"] not in seen:
                    events.append(event)
            queued, _ = merge_pending_events(pending, events)
            available_room = max(0, MAX_PENDING_EVENTS - len(queued))
            bsm_records, bsm_available = collect_bsm(auditpipe, event_names, available_room)
            if not bsm_available:
                warnings.append("openbsm-audit")
                if auditpipe is not None:
                    auditpipe = open_auditpipe()
            events.extend(bsm_records)
            # OpenBSM is a stream, so persist collected events before sending;
            # unlike Unified Logging, drained auditpipe records cannot be reread.
            pending, overflow = merge_pending_events(pending, events)
            if overflow:
                warnings.append("local-queue-full")
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
            pending, overflow = merge_pending_events(pending, [])
            warnings.append("unified-log")
            print("Warning: Unified Log read failed: " + str(error), file=sys.stderr)
        try:
            state["pending_events"] = pending
            secure_write(STATE_PATH, json.dumps(state, separators=(",", ":")))
            if pending:
                for start in range(0, len(pending), 2000):
                    send_batch(token, pending[start:start + 2000], warnings)
            else:
                send_batch(token, [], warnings)
            sent_ids = [event["record_id"] for event in pending if isinstance(event, dict) and isinstance(event.get("record_id"), str)]
            seen_list = list(dict.fromkeys(seen_list + sent_ids))[-4096:]
            seen = set(seen_list)
            state["seen"] = seen_list
            state["pending_events"] = []
            # If the local retry queue filled, leave the checkpoint unchanged so
            # Unified Logging can be replayed after pending events drain.
            if not overflow and unified_read_ok:
                state["unified_checkpoint"] = next_checkpoint
            state["policy_ack"] = CURRENT_POLICY_ACK
            secure_write(STATE_PATH, json.dumps(state, separators=(",", ":")))
            print(f"Sent {len(pending)} selected event(s); check-in successful.")
        except (OSError, urllib.error.URLError, urllib.error.HTTPError, RuntimeError) as error:
            print("CyberShield check-in failed; queued events and the log checkpoint were retained for retry: " + str(error), file=sys.stderr)
        time.sleep(15)


def main():
    require_macos()
    parser = argparse.ArgumentParser(description="CyberShield macOS Unified Log and OpenBSM agent")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--install", action="store_true")
    group.add_argument("--run", action="store_true")
    group.add_argument("--start", action="store_true")
    group.add_argument("--stop", action="store_true")
    group.add_argument("--uninstall", action="store_true")
    args = parser.parse_args()
    if args.install: install()
    elif args.run: run()
    elif args.start: start()
    elif args.stop: stop()
    else: stop(uninstall=True)


if __name__ == "__main__":
    main()
