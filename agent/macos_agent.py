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
VERSION = "1.5.0"
APP_DIR = Path("/Library/Application Support/CyberShield")
SCRIPT_PATH = APP_DIR / "macos_agent.py"
TOKEN_PATH = APP_DIR / "device-token"
STATE_PATH = APP_DIR / "state.json"
LOG_DIR = APP_DIR / "logs"
PLIST_PATH = Path("/Library/LaunchDaemons/com.cybershield.agent.plist")
HOSTS_PATH = Path("/etc/hosts")
POLICY_BEGIN = "# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY"
POLICY_END = "# END CYBERSHIELD DOMAIN BLOCK POLICY"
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
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{24}", revision):
        return {"revision": str(revision or "")[:24], "status": "error", "error": "Invalid policy revision."}
    if not isinstance(domains, list) or len(domains) > 500:
        return {"revision": revision, "status": "error", "error": "Invalid or oversized domain policy."}
    normalized = []
    label_pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    for value in domains:
        if not isinstance(value, str) or len(value) > 253:
            return {"revision": revision, "status": "error", "error": "Invalid hostname in policy."}
        domain = value.lower().rstrip(".")
        labels = domain.split(".")
        if len(labels) < 2 or len(labels[-1]) < 2 or any(not label_pattern.fullmatch(label) for label in labels):
            return {"revision": revision, "status": "error", "error": "Invalid hostname in policy."}
        if domain not in normalized:
            normalized.append(domain)
    try:
        original = HOSTS_PATH.read_text(encoding="utf-8")
        lines = original.splitlines()
        begin_positions = [index for index, line in enumerate(lines) if line.strip() == POLICY_BEGIN]
        end_positions = [index for index, line in enumerate(lines) if line.strip() == POLICY_END]
        if len(begin_positions) != len(end_positions) or len(begin_positions) > 1:
            raise RuntimeError("Managed hosts-file markers are inconsistent; file left unchanged.")
        if not begin_positions and not normalized:
            return {"revision": revision, "status": "applied", "error": ""}
        if begin_positions:
            start, end = begin_positions[0], end_positions[0]
            if end < start:
                raise RuntimeError("Managed hosts-file markers are inconsistent; file left unchanged.")
            lines = lines[:start] + lines[end + 1:]
        if normalized:
            lines.extend([""] if lines and lines[-1] else [])
            lines.append(POLICY_BEGIN)
            for domain in normalized:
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
        return {"revision": revision, "status": "applied", "error": ""}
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
