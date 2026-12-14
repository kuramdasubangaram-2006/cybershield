#!/usr/bin/env python3
"""CyberShield Linux systemd-journal agent; sends selected auth-event metadata only."""
import argparse
import datetime as dt
import errno
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ENDPOINT = "https://cybershield-kb.onrender.com/api/agent/events"
VERSION = "1.5.1"
INSTALL_DIR = Path("/opt/cybershield")
SCRIPT_PATH = INSTALL_DIR / "linux_agent.py"
STATE_DIR = Path("/var/lib/cybershield-agent")
TOKEN_PATH = STATE_DIR / "device-token"
STATE_PATH = STATE_DIR / "state.json"
UNIT_PATH = Path("/etc/systemd/system/cybershield-agent.service")
HOSTS_PATH = Path("/etc/hosts")
POLICY_BEGIN = "# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY"
POLICY_END = "# END CYBERSHIELD DOMAIN BLOCK POLICY"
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
                except OSError:
                    pass
                os.replace(temporary, HOSTS_PATH)
            except OSError as error:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
                if error.errno != errno.EROFS:
                    raise
                # systemd ProtectSystem=strict permits writes to the explicitly
                # allow-listed hosts file, but not creating a sibling in /etc.
                # Fall back to updating that existing file in place.
                try:
                    with HOSTS_PATH.open("r+b") as handle:
                        handle.write(updated.encode("utf-8"))
                        handle.truncate()
                        handle.flush()
                        os.fsync(handle.fileno())
                except OSError:
                    # Restore the original content if the direct write fails.
                    with HOSTS_PATH.open("wb") as handle:
                        handle.write(original.encode("utf-8"))
                        handle.flush()
                        os.fsync(handle.fileno())
                    raise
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
