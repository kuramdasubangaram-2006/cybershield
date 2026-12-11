#!/usr/bin/env python3
"""CyberShield macOS Unified Logging agent; uploads only selected auth-event metadata."""
import argparse
import datetime as dt
import getpass
import hashlib
import ipaddress
import json
import os
import plistlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

ENDPOINT = "https://cybershield-kb.onrender.com/api/agent/events"
VERSION = "1.0.0"
APP_DIR = Path.home() / "Library" / "Application Support" / "CyberShield"
SCRIPT_PATH = APP_DIR / "macos_agent.py"
TOKEN_PATH = APP_DIR / "device-token"
STATE_PATH = APP_DIR / "state.json"
LOG_DIR = APP_DIR / "logs"
PLIST_PATH = Path.home() / "Library" / "LaunchAgents" / "com.cybershield.agent.plist"
IP_PATTERN = re.compile(r"(?<![\w:])(?:\d{1,3}\.){3}\d{1,3}(?!\d)|(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")


def require_macos():
    if sys.platform != "darwin":
        raise SystemExit("This agent runs on macOS only.")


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
    token = getpass.getpass("Paste the private device token (input is hidden): ").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        raise SystemExit("The device token format is invalid. Copy the full token from CyberShield and try again.")
    APP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    LOG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    shutil.copy2(Path(__file__).resolve(), SCRIPT_PATH)
    os.chmod(SCRIPT_PATH, 0o700)
    secure_write(TOKEN_PATH, token)
    secure_write(STATE_PATH, json.dumps({"seen": []}))
    PLIST_PATH.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(PLIST_PATH.parent, 0o700)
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
    launchctl("unload", "-w", str(PLIST_PATH))
    result = launchctl("load", "-w", str(PLIST_PATH))
    if result.returncode:
        raise SystemExit("macOS could not start the LaunchAgent: " + result.stderr.strip())
    print("CyberShield macOS agent installed and started for this account.")
    print("It sends selected SSH/sudo event types and IPs only when present in the system log. Full messages and usernames are not uploaded.")


def stop(uninstall=False):
    launchctl("unload", "-w", str(PLIST_PATH))
    if uninstall:
        PLIST_PATH.unlink(missing_ok=True)
        shutil.rmtree(APP_DIR, ignore_errors=True)
        print("CyberShield macOS agent and its local token were removed.")
    else:
        print("CyberShield macOS agent stopped. Run its installer again to start it.")


def start():
    if not PLIST_PATH.is_file():
        raise SystemExit("The CyberShield LaunchAgent is not installed. Run the installer from the Agents page first.")
    result = launchctl("load", "-w", str(PLIST_PATH))
    if result.returncode:
        raise SystemExit("macOS could not start the LaunchAgent: " + result.stderr.strip())
    print("CyberShield macOS agent started in the background. Refresh the Agents page in 15–30 seconds to check Online status.")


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


def send_batch(token, events, warnings):
    body = json.dumps({"agent_version": VERSION, "warning_channels": warnings, "events": events}, separators=(",", ":")).encode()
    request = urllib.request.Request(ENDPOINT, data=body, headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=20) as response:
        if response.status < 200 or response.status >= 300:
            raise RuntimeError("Server returned HTTP " + str(response.status))


def run():
    if not TOKEN_PATH.is_file():
        raise SystemExit("Device token is missing. Reinstall the agent from CyberShield.")
    token = TOKEN_PATH.read_text(encoding="utf-8").strip()
    state = json.loads(STATE_PATH.read_text(encoding="utf-8")) if STATE_PATH.exists() else {"seen": []}
    seen = set(state.get("seen", []))
    print("CyberShield macOS agent running. Press Ctrl+C to stop the foreground process.")
    while True:
        warnings = []
        try:
            records = collect()
            events = []
            next_seen = set(seen)
            for record in records:
                event = make_event(record)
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
            secure_write(STATE_PATH, json.dumps({"seen": list(seen)}))
            print(f"Sent {len(events)} selected event(s); check-in successful.")
        except (OSError, urllib.error.URLError, urllib.error.HTTPError, RuntimeError) as error:
            print("CyberShield check-in failed; event deduplication state was not advanced: " + str(error), file=sys.stderr)
        time.sleep(15)


def main():
    require_macos()
    parser = argparse.ArgumentParser(description="CyberShield macOS Unified Logging agent")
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
