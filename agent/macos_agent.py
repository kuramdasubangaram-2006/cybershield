#!/usr/bin/env python3
"""CyberShield macOS Unified Log and OpenBSM audit metadata collector."""
import argparse
import csv
import datetime as dt
import getpass
import hashlib
import ipaddress
import json
import os
import plistlib
from pathlib import Path
import pwd
import re
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ENDPOINT = "https://cybershield-kb.onrender.com/api/agent/events"
VERSION = "1.3.0"
APP_DIR = Path("/Library/Application Support/CyberShield")
SCRIPT_PATH = APP_DIR / "macos_agent.py"
TOKEN_PATH = APP_DIR / "device-token"
STATE_PATH = APP_DIR / "state.json"
CATEGORY_CACHE_PATH = APP_DIR / "category-domain-cache.json"
LOG_DIR = APP_DIR / "logs"
PLIST_PATH = Path("/Library/LaunchDaemons/com.cybershield.agent.plist")
HOSTS_PATH = Path("/etc/hosts")
POLICY_BEGIN = "# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY"
POLICY_END = "# END CYBERSHIELD DOMAIN BLOCK POLICY"
MAX_POLICY_DOMAINS = 160000
CATEGORY_CACHE_TTL = 24 * 60 * 60
CATEGORY_CACHE_MAX_STALE = 30 * 24 * 60 * 60
CATEGORY_FEEDS = {
    "adult": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/nsfw-onlydomains.txt",
    "browser_games": "https://raw.githubusercontent.com/dkorunic/browser-games-blocklist/main/hosts.txt",
    "youtube": "https://blocklistproject.github.io/Lists/youtube.txt",
}
LAST_POLICY_ATTEMPT = 0.0
AUDITPIPE_PATH = "/dev/auditpipe"
PRAUDIT_PATH = "/usr/sbin/praudit"
IP_PATTERN = re.compile(r"(?<![\w:])(?:\d{1,3}\.){3}\d{1,3}(?!\d)|(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")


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


def install():
    admin_required()
    old_token = ""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        try:
            old_home = Path(pwd.getpwnam(sudo_user).pw_dir)
            old_app_dir = old_home / "Library" / "Application Support" / "CyberShield"
            old_token = (old_app_dir / "device-token").read_text(encoding="utf-8").strip()
            old_plist = old_home / "Library" / "LaunchAgents" / "com.cybershield.agent.plist"
            if old_plist.exists():
                launchctl("bootout", f"gui/{pwd.getpwnam(sudo_user).pw_uid}", str(old_plist))
                old_plist.unlink(missing_ok=True)
            if old_app_dir.exists():
                shutil.rmtree(old_app_dir, ignore_errors=True)
        except (KeyError, OSError):
            old_token = ""
    prompt = ("Paste the private device token (input is hidden; press Enter to reuse this Mac's existing token): "
              if old_token else "Paste the private device token (input is hidden): ")
    token = getpass.getpass(prompt).strip() or old_token
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        raise SystemExit("The device token format is invalid. Copy the full token from CyberShield and try again.")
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


def collect():
    predicate = 'process == "sshd" OR process == "sudo"'
    result = subprocess.run(["/usr/bin/log", "show", "--style", "json", "--last", "45s", "--info", "--predicate", predicate],
                            check=True, capture_output=True, text=True, timeout=20)
    return records_from_json(result.stdout)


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


def collect_bsm(auditpipe, event_names):
    if auditpipe is None or auditpipe.stdout is None or auditpipe.poll() is not None:
        return [], False
    records = []
    pending = getattr(auditpipe, "_cybershield_pending", b"")
    stream_ended = False
    try:
        while len(records) < 500:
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
    global CURRENT_POLICY_ACK, LAST_POLICY_ATTEMPT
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
    if isinstance(policy, dict):
        revision = policy.get("revision")
        ack = CURRENT_POLICY_ACK or {}
        same_policy = ack.get("revision") == revision
        retry_wait = 0 if ack.get("status") == "unsupported" else 300 if ack.get("status") == "error" else CATEGORY_CACHE_TTL
        if not (same_policy and time.time() - LAST_POLICY_ATTEMPT < retry_wait):
            CURRENT_POLICY_ACK = apply_domain_policy(policy)
            LAST_POLICY_ATTEMPT = time.time()


def _valid_category_domain(value):
    value = value.lower().rstrip(".")
    labels = value.split(".")
    pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    excluded = (".localhost", ".local", ".invalid", ".test", ".arpa")
    return (
        len(value) <= 253 and len(labels) >= 2 and len(labels[-1]) >= 2
        and all(pattern.fullmatch(label) for label in labels)
        and not value.endswith(excluded)
        and value not in {"cybershield-kb.onrender.com", "onrender.com"}
    )


def _parse_category_feed(body):
    domains = set()
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "!", "[", "@@")):
            continue
        if line.startswith("||"):
            candidate = re.split(r"[\^$/*]", line[2:], maxsplit=1)[0]
        else:
            parts = line.split()
            if len(parts) > 1 and parts[0] in {"0.0.0.0", "127.0.0.1", "::", "::1"}:
                candidate = parts[1]
            elif len(parts) == 1:
                candidate = parts[0]
            else:
                continue
        candidate = candidate.strip().lower().rstrip(".")
        if _valid_category_domain(candidate):
            domains.add(candidate)
        if len(domains) > MAX_POLICY_DOMAINS:
            raise ValueError("Category feed exceeds the device domain limit.")
    if not domains:
        raise ValueError("Category feed contained no valid hostnames.")
    return sorted(domains)


def load_category_domains(categories):
    if not categories:
        return [], []
    if len(categories) > len(CATEGORY_FEEDS) or any(category not in CATEGORY_FEEDS for category in categories):
        raise ValueError("Unsupported website category in policy.")
    try:
        cache = json.loads(CATEGORY_CACHE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        cache = {}
    cache = cache if isinstance(cache, dict) else {}
    now = time.time()
    combined = set()
    stale = []
    cache_changed = False
    for category in categories:
        entry = cache.get(category) if isinstance(cache.get(category), dict) else {}
        domains = entry.get("domains") if isinstance(entry.get("domains"), list) else []
        try:
            age = max(0, now - float(entry.get("fetched_at", 0)))
        except (TypeError, ValueError):
            age = CATEGORY_CACHE_MAX_STALE + 1
        if age >= CATEGORY_CACHE_TTL:
            try:
                request = urllib.request.Request(CATEGORY_FEEDS[category], headers={"User-Agent": "CyberShield-WebFilter/1.0"})
                with urllib.request.urlopen(request, timeout=25) as response:
                    body = response.read(20 * 1024 * 1024 + 1)
                if len(body) > 20 * 1024 * 1024:
                    raise ValueError("Category feed exceeds the 20 MB download limit.")
                domains = _parse_category_feed(body.decode("utf-8", errors="replace"))
                cache[category] = {"fetched_at": now, "domains": domains}
                cache_changed = True
                age = 0
            except (OSError, ValueError, urllib.error.URLError) as error:
                if not domains or age > CATEGORY_CACHE_MAX_STALE:
                    raise RuntimeError(f"Could not refresh {category} category list and no usable cached copy exists.") from error
                stale.append(category)
        for domain in domains:
            if isinstance(domain, str) and _valid_category_domain(domain):
                combined.add(domain)
            if len(combined) > MAX_POLICY_DOMAINS:
                raise ValueError("Combined category feeds exceed the device domain limit.")
    if cache_changed:
        secure_write(CATEGORY_CACHE_PATH, json.dumps(cache, separators=(",", ":")), 0o600)
    return sorted(combined), stale


def apply_domain_policy(policy):
    """Apply exact hostnames and selected cached category feeds to the managed hosts block."""
    if not isinstance(policy, dict):
        return None
    revision = policy.get("revision")
    domains = policy.get("blocked_domains")
    categories = policy.get("blocked_categories", [])
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{24}", revision):
        return {"revision": str(revision or "")[:24], "status": "error", "error": "Invalid policy revision."}
    if not isinstance(domains, list) or len(domains) > 500 or not isinstance(categories, list):
        return {"revision": revision, "status": "error", "error": "Invalid or oversized domain policy."}
    normalized = set()
    label_pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    for value in domains:
        if not isinstance(value, str) or len(value) > 253:
            return {"revision": revision, "status": "error", "error": "Invalid hostname in policy."}
        domain = value.lower().rstrip(".")
        labels = domain.split(".")
        if len(labels) < 2 or len(labels[-1]) < 2 or any(not label_pattern.fullmatch(label) for label in labels):
            return {"revision": revision, "status": "error", "error": "Invalid hostname in policy."}
        normalized.add(domain)
    try:
        category_domains, stale_categories = load_category_domains(categories)
    except (OSError, RuntimeError, ValueError) as error:
        message = re.sub(r"[\x00-\x1f]+", " ", str(error)).strip()[:220]
        return {"revision": revision, "status": "error", "error": message or "Category list could not be loaded."}
    for domain in category_domains:
        normalized.add(domain)
    if len(normalized) > MAX_POLICY_DOMAINS:
        return {"revision": revision, "status": "error", "error": "Selected categories exceed the 160,000-domain device limit."}
    try:
        original = HOSTS_PATH.read_text(encoding="utf-8")
        lines = original.splitlines()
        begin_positions = [index for index, line in enumerate(lines) if line.strip() == POLICY_BEGIN]
        end_positions = [index for index, line in enumerate(lines) if line.strip() == POLICY_END]
        if len(begin_positions) != len(end_positions) or len(begin_positions) > 1:
            raise RuntimeError("Managed hosts-file markers are inconsistent; file left unchanged.")
        if not begin_positions and not normalized:
            status = "error" if stale_categories else "applied"
            error_text = "Category source unavailable; using cached list: " + ", ".join(stale_categories) if stale_categories else ""
            return {"revision": revision, "status": status, "error": error_text[:220]}
        if begin_positions:
            start, end = begin_positions[0], end_positions[0]
            if end < start:
                raise RuntimeError("Managed hosts-file markers are inconsistent; file left unchanged.")
            lines = lines[:start] + lines[end + 1:]
        if normalized:
            lines.extend([""] if lines and lines[-1] else [])
            lines.append(POLICY_BEGIN)
            for domain in sorted(normalized):
                lines.append(f"0.0.0.0 {domain}")
                lines.append(f":: {domain}")
            lines.append(POLICY_END)
        updated = "\n".join(lines).rstrip("\n") + "\n"
        if updated != original:
            file_stat = HOSTS_PATH.stat()
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n", dir=str(HOSTS_PATH.parent), delete=False) as handle:
                temporary = Path(handle.name)
                handle.write(updated)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, stat.S_IMODE(file_stat.st_mode))
            try:
                os.chown(temporary, file_stat.st_uid, file_stat.st_gid)
            except OSError:
                pass
            os.replace(temporary, HOSTS_PATH)
        if shutil.which("dscacheutil"):
            subprocess.run(["dscacheutil", "-flushcache"], timeout=5, capture_output=True)
        status = "error" if stale_categories else "applied"
        error_text = "Category source unavailable; using cached list: " + ", ".join(stale_categories) if stale_categories else ""
        return {"revision": revision, "status": status, "error": error_text[:220]}
    except Exception as error:
        message = re.sub(r"[\x00-\x1f]+", " ", str(error)).strip()[:220]
        return {"revision": revision, "status": "error", "error": message or "Policy application failed."}


def clear_managed_domain_blocks():
    result = apply_domain_policy({"revision": "0" * 24, "blocked_domains": []})
    if result and result["status"] == "error":
        print("Warning: could not clear managed domain blocks: " + result["error"], file=sys.stderr)


def run():
    global CURRENT_POLICY_ACK
    if not TOKEN_PATH.is_file():
        raise SystemExit("Device token is missing. Reinstall the agent from CyberShield.")
    token = TOKEN_PATH.read_text(encoding="utf-8").strip()
    state = json.loads(STATE_PATH.read_text(encoding="utf-8")) if STATE_PATH.exists() else {"seen": []}
    CURRENT_POLICY_ACK = state.get("policy_ack") if isinstance(state.get("policy_ack"), dict) else None
    seen = set(state.get("seen", []))
    event_names = audit_event_names()
    auditpipe = open_auditpipe()
    print("CyberShield macOS agent running. Press Ctrl+C to stop the foreground process.")
    while True:
        warnings = []
        try:
            records = collect()
            bsm_records, bsm_available = collect_bsm(auditpipe, event_names)
            records.extend(bsm_records)
            if not bsm_available:
                warnings.append("openbsm-audit")
                if auditpipe is not None:
                    auditpipe = open_auditpipe()
            events = []
            next_seen = set(seen)
            for record in records:
                event = record if record.get("channel") == "macOS/OpenBSM Audit" else make_event(record)
                if event and event["record_id"] not in next_seen:
                    events.append(event)
                    next_seen.add(event["record_id"])
            # A bounded recent-key set prevents repeated rows without growing forever.
            next_seen = set(list(next_seen)[-4096:])
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
            events = []
            next_seen = seen
            warnings.append("unified-log")
            print("Warning: Unified Log read failed: " + str(error), file=sys.stderr)
        try:
            send_batch(token, events, warnings)
            seen = next_seen
            secure_write(STATE_PATH, json.dumps({"seen": list(seen), "policy_ack": CURRENT_POLICY_ACK}))
            print(f"Sent {len(events)} selected event(s); check-in successful.")
        except (OSError, urllib.error.URLError, urllib.error.HTTPError, RuntimeError) as error:
            print("CyberShield check-in failed; event deduplication state was not advanced: " + str(error), file=sys.stderr)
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
