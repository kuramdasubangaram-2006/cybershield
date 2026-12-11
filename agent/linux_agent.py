#!/usr/bin/env python3
"""CyberShield Linux systemd-journal agent; sends selected auth-event metadata only."""
import argparse
import datetime as dt
import getpass
import hashlib
import ipaddress
import json
import os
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
INSTALL_DIR = Path("/opt/cybershield")
SCRIPT_PATH = INSTALL_DIR / "linux_agent.py"
STATE_DIR = Path("/var/lib/cybershield-agent")
TOKEN_PATH = STATE_DIR / "device-token"
STATE_PATH = STATE_DIR / "state.json"
UNIT_PATH = Path("/etc/systemd/system/cybershield-agent.service")
IP_PATTERN = re.compile(r"(?<![\w:])(?:\d{1,3}\.){3}\d{1,3}(?!\d)|(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")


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


def install():
    admin_required()
    token = getpass.getpass("Paste the private device token (input is hidden): ").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        raise SystemExit("The device token format is invalid. Copy the full token from CyberShield and try again.")
    INSTALL_DIR.mkdir(parents=True, exist_ok=True, mode=0o755)
    shutil.copy2(Path(__file__).resolve(), SCRIPT_PATH)
    os.chmod(SCRIPT_PATH, 0o755)
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(STATE_DIR, 0o700)
    secure_write(TOKEN_PATH, token)
    secure_write(STATE_PATH, json.dumps({"cursor": ""}))
    unit = (
        "[Unit]\nDescription=CyberShield Linux security event agent\nAfter=network-online.target systemd-journald.service\nWants=network-online.target\n\n"
        "[Service]\nType=simple\nExecStart=" + sys.executable + " " + str(SCRIPT_PATH) + " --run\n"
        "Restart=always\nRestartSec=10\nUser=root\nNoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\n"
        "ReadWritePaths=" + str(STATE_DIR) + "\nPrivateTmp=true\n\n[Install]\nWantedBy=multi-user.target\n"
    )
    secure_write(UNIT_PATH, unit, 0o644)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    # Restart even when already active so a replaced token is reloaded from disk.
    subprocess.run(["systemctl", "enable", "cybershield-agent.service"], check=True)
    subprocess.run(["systemctl", "restart", "cybershield-agent.service"], check=True)
    print("CyberShield Linux agent installed and started as a system service.")
    print("It sends selected SSH/sudo event types and an IP only when found in the event. No full messages or usernames are uploaded.")


def stop(uninstall=False):
    admin_required()
    subprocess.run(["systemctl", "disable", "--now", "cybershield-agent.service"], check=False)
    if uninstall:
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
    command = ["journalctl", "--no-pager", "--output=json", "--quiet", "-n", "500"]
    command += ["--after-cursor=" + cursor] if cursor else ["--since", "30 seconds ago"]
    result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=12)
    records = []
    for line in result.stdout.splitlines():
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def send_batch(token, events, warnings):
    body = json.dumps({"agent_version": VERSION, "warning_channels": warnings, "events": events}, separators=(",", ":")).encode()
    request = urllib.request.Request(ENDPOINT, data=body, headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=20) as response:
        if response.status < 200 or response.status >= 300:
            raise RuntimeError("Server returned HTTP " + str(response.status))


def run():
    admin_required()
    if not TOKEN_PATH.is_file():
        raise SystemExit("Device token is missing. Reinstall the agent from CyberShield.")
    token = TOKEN_PATH.read_text(encoding="utf-8").strip()
    state = json.loads(STATE_PATH.read_text(encoding="utf-8")) if STATE_PATH.exists() else {"cursor": ""}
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
        try:
            send_batch(token, events, warnings)
            cursor = next_cursor
            secure_write(STATE_PATH, json.dumps({"cursor": cursor}))
            print(f"Sent {len(events)} selected event(s); check-in successful.")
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
