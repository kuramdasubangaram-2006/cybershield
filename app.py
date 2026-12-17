"""CyberShield's Flask application entry point."""

from functools import wraps
import base64
import csv
import hashlib
import hmac
import http.client
import ipaddress
import io
import json
import os
import re
import secrets
import shlex
from datetime import datetime, timezone, timedelta
from pathlib import Path, PurePath
from urllib.parse import urlsplit, urlunsplit

import requests
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from authlib.integrations.flask_client import OAuth
    _OAUTH_IMPORT_ERROR = None
except ImportError as exc:  # Keep local startup usable until dependencies are installed.
    OAuth = None
    _OAUTH_IMPORT_ERROR = str(exc)

from database import INTEGRITY_ERRORS, close_db, get_db, init_db
from detectors import analyze_file, analyze_logs, analyze_nessus_report, analyze_url
from site_inspector import inspect_public_site
from pdf_reports import build_agent_events_pdf, build_scan_pdf


load_dotenv()
INDIA_TIMEZONE = timezone(timedelta(hours=5, minutes=30), name="IST")
GUEST_FREE_SCANS = 4


def risk_level(value):
    """Normalize current and older stored labels to the display scale."""
    return {
        "informational": "Info",
        "unverified": "Info",
        "review": "Low",
        "normal": "Info",
        "low": "Low",
        "medium": "Medium",
        "high": "High",
        "critical": "Critical",
    }.get(str(value).lower(), str(value).title())


def display_module_name(value):
    """Keep imported scanner reports grouped under the Log Analysis tool."""
    return "Log Analysis" if value == "Nessus Report" else value


def ensure_saved_log_summaries(details):
    """Build missing report charts from already-saved parsed log events only."""
    events = details.get("log_events")
    if not isinstance(events, list) or not events:
        return details

    counts = {label: 0 for label in ("Info", "Low", "Medium", "High", "Critical")}
    aliases = {
        "INFO": "Info", "INFORMATIONAL": "Info", "NOTICE": "Info", "WARNING": "Info",
        "WARN": "Info", "DEBUG": "Info", "VERBOSE": "Info", "NOT SPECIFIED": "Info",
        "NONE": "Info", "LOW": "Low", "MEDIUM": "Medium",
        "MODERATE": "Medium", "HIGH": "High", "CRITICAL": "Critical", "CRIT": "Critical",
        "ALERT": "Critical", "EMERGENCY": "Critical", "FATAL": "Critical",
    }
    saved_counts = details.get("log_severity_counts")
    if isinstance(saved_counts, dict) and saved_counts:
        for raw, count in saved_counts.items():
            try:
                counts[aliases.get(str(raw).upper(), "Info")] += int(count)
            except (TypeError, ValueError):
                continue
    else:
        for event in events:
            if not isinstance(event, dict):
                continue
            raw = str(event.get("severity") or "Info").upper()
            counts[aliases.get(raw, "Info")] += 1
    details["log_severity_counts"] = counts

    if not details.get("cvss_severity_counts"):
        counts = {label: 0 for label in ("None", "Low", "Medium", "High", "Critical")}
        for event in events:
            if not isinstance(event, dict):
                continue
            try:
                score = float(event.get("cvss_base_calculated"))
            except (TypeError, ValueError):
                continue
            if not 0.0 <= score <= 10.0:
                continue
            severity = (
                "None" if score == 0.0 else "Low" if score < 4.0 else
                "Medium" if score < 7.0 else "High" if score < 9.0 else "Critical"
            )
            counts[severity] += 1
        details["cvss_severity_counts"] = counts
        details["cvss_unscored_count"] = len(events) - sum(counts.values())
    return details


def dashboard_analytics(db, user_id=None):
    """Build chart series from real visible scan records without retaining extra data."""
    scope = " WHERE user_hidden_at IS NULL" if user_id is not None else ""
    parameters = (user_id,) if user_id is not None else ()
    if user_id is not None:
        scope += " AND user_id = ?"
    risk_rows = db.execute(
        "SELECT lower(risk) AS risk, COUNT(*) AS count FROM scans" + scope + " GROUP BY lower(risk)",
        parameters,
    ).fetchall()
    module_rows = db.execute(
        "SELECT module, COUNT(*) AS count FROM scans" + scope + " GROUP BY module",
        parameters,
    ).fetchall()

    risk_counts = {label: 0 for label in ("Info", "Low", "Medium", "High", "Critical")}
    for row in risk_rows:
        label = risk_level(row["risk"])
        if label not in risk_counts:
            label = "Low"
        risk_counts[label] += row["count"]
    risk_total = sum(risk_counts.values())
    risk_colors = {"Info": "#34d399", "Low": "#55b8ff", "Medium": "#c58bff", "High": "#ffb84d", "Critical": "#ff5878"}
    risk_data = [
        {"label": label, "count": count, "percent": round(count * 100 / risk_total, 1) if risk_total else 0, "color": risk_colors[label]}
        for label, count in risk_counts.items()
    ]
    stops = []
    degrees = 0.0
    for item in risk_data:
        if item["count"]:
            next_degrees = degrees + item["count"] * 360 / risk_total
            stops.append(f"{item['color']} {degrees:.2f}deg {next_degrees:.2f}deg")
            degrees = next_degrees
    risk_gradient = f"conic-gradient({', '.join(stops)})" if stops else ""

    module_order = ("URL Scanner", "File Analyzer", "Log Analysis")
    module_counts = {name: 0 for name in module_order}
    for row in module_rows:
        name = display_module_name(row["module"])
        module_counts[name] = module_counts.get(name, 0) + row["count"]
    module_total = sum(module_counts.values())
    module_data = [
        {"label": display_module_name(name), "count": count, "percent": round(count * 100 / module_total, 1) if module_total else 0}
        for name, count in module_counts.items()
    ]

    today = datetime.now(INDIA_TIMEZONE).date()
    days = [today - timedelta(days=offset) for offset in range(6, -1, -1)]
    first_day = datetime.combine(days[0], datetime.min.time(), tzinfo=INDIA_TIMEZONE)
    cutoff = first_day.astimezone(timezone.utc)
    if current_app.config.get("DATABASE_URL"):
        cutoff_parameter = cutoff
    else:
        cutoff_parameter = cutoff.strftime("%Y-%m-%d %H:%M:%S")
    recent_scope = " WHERE created_at >= ?" + (" AND user_hidden_at IS NULL AND user_id = ?" if user_id is not None else "")
    recent_parameters = (cutoff_parameter, user_id) if user_id is not None else (cutoff_parameter,)
    recent_rows = db.execute(
        "SELECT module, risk, created_at FROM scans" + recent_scope,
        recent_parameters,
    ).fetchall()

    daily = {day: {"total": 0, "review": 0, "high": 0} for day in days}
    for row in recent_rows:
        try:
            local_day = parse_utc_datetime(row["created_at"]).astimezone(INDIA_TIMEZONE).date()
        except (TypeError, ValueError):
            continue
        if local_day not in daily:
            continue
        item = daily[local_day]
        item["total"] += 1
        label = risk_level(row["risk"])
        if label in {"Low", "Medium", "High", "Critical"}:
            item["review"] += 1
        if label in {"High", "Critical"}:
            item["high"] += 1

    max_count = max((values["total"] for values in daily.values()), default=0)
    chart_width, chart_height = 700, 190
    left, right, top, bottom = 40, 688, 14, 157
    x_step = (right - left) / 6

    def series_points(key):
        points = []
        for index, day in enumerate(days):
            count = daily[day][key]
            y = bottom - (count / max_count * (bottom - top) if max_count else 0)
            points.append(f"{left + index * x_step:.1f},{y:.1f}")
        return " ".join(points)

    activity = [
        {"label": day.strftime("%a"), "date": day.strftime("%b %d"), "total": daily[day]["total"], "review": daily[day]["review"], "high": daily[day]["high"], "x": round(left + index * x_step, 1)}
        for index, day in enumerate(days)
    ]
    return {
        "risk_data": risk_data,
        "risk_total": risk_total,
        "risk_gradient": risk_gradient,
        "module_data": module_data,
        "module_total": module_total,
        "activity": activity,
        "activity_series": {"total": series_points("total"), "review": series_points("review"), "high": series_points("high")},
        "activity_max": max_count,
        "chart_width": chart_width,
        "chart_height": chart_height,
        "chart_left": left,
        "chart_right": right,
        "chart_top": top,
        "chart_bottom": bottom,
    }


def persisted_analysis_details(result):
    """Keep derived findings only; never persist uploaded bytes or pasted log text."""
    allowed = {
        "label", "explanation", "site_explanation", "redirect_chain", "social_links", "social_links_truncated", "social_links_checked", "social_links_incomplete", "threat_intel", "virustotal", "indicators", "recommendations", "url_local_summary",
        "facts", "line_count", "counts", "event_categories", "log_events",
        "log_severity_counts", "cvss_severity_counts", "cvss_unscored_count",
        "nessus_report_name", "nessus_findings", "nessus_counts", "nessus_total_items",
        "file_type", "size", "sha256", "findings", "analysis_scope",
    }
    return {key: value for key, value in result.items() if key in allowed}


URL_REPORT_FACTS = {
    "HTTP status", "Final URL", "Redirects followed", "Page title", "Meta description",
}


def concise_url_facts(facts):
    """Keep URL reports focused on the address and useful page identity details."""
    if not isinstance(facts, dict):
        return {}
    return {key: value for key, value in facts.items() if key in URL_REPORT_FACTS}


def virustotal_lookup(kind, value, api_key):
    """Read an existing VirusTotal hash/URL report; never upload a file or URL."""
    result = {"source": "VirusTotal", "status": "Not configured", "stats": {}, "engines": []}
    if not api_key:
        return result
    if kind == "files":
        if not re.fullmatch(r"[a-fA-F0-9]{64}", str(value)):
            return {**result, "status": "Not checked"}
        object_id = str(value).lower()
    elif kind == "urls":
        parsed = urlsplit(value if "://" in value else f"https://{value}")
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            return {**result, "status": "Not checked"}
        submitted_url = urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path or "/", parsed.query, ""))
        object_id = base64.urlsafe_b64encode(submitted_url.encode("utf-8")).decode("ascii").rstrip("=")
    else:
        raise ValueError("Unsupported VirusTotal lookup type.")

    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/{kind}/{object_id}",
            headers={"x-apikey": api_key},
            timeout=(3, 8),
            allow_redirects=False,
        )
    except requests.RequestException:
        return {**result, "status": "Unavailable"}
    if response.status_code == 404:
        return {**result, "status": "No prior report"}
    if response.status_code != 200:
        return {**result, "status": "Unavailable", "http_status": response.status_code}
    try:
        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        raw_results = attributes.get("last_analysis_results", {})
    except (ValueError, AttributeError):
        return {**result, "status": "Unavailable"}
    if not isinstance(stats, dict) or not isinstance(raw_results, dict):
        return {**result, "status": "Unavailable"}

    engines = []
    for key, item in raw_results.items():
        if not isinstance(item, dict):
            continue
        category = str(item.get("category") or "unrated").lower()
        raw_result = item.get("result")
        if raw_result:
            engine_result = str(raw_result)
        elif category == "undetected":
            engine_result = "No detection reported"
        elif category in {"failure", "timeout", "confirmed-timeout", "type-unsupported"}:
            engine_result = "No verdict returned"
        else:
            engine_result = "No result"
        engines.append({
            "name": str(item.get("engine_name") or key)[:100],
            "category": category,
            "result": engine_result[:240],
            "version": str(item.get("engine_version") or "")[:40],
            "update": str(item.get("engine_update") or "")[:40],
        })
    order = {"malicious": 0, "suspicious": 1, "harmless": 2, "undetected": 3, "timeout": 4, "failure": 5}
    engines.sort(key=lambda item: (order.get(item["category"], 6), item["name"].casefold()))
    clean_stats = {str(key): max(0, int(count)) for key, count in stats.items() if isinstance(count, int) and not isinstance(count, bool)}
    return {
        **result,
        "status": "Report found",
        "stats": clean_stats,
        "engines": engines[:120],
        "last_analysis_date": attributes.get("last_analysis_date"),
        "meaningful_name": str(attributes.get("meaningful_name") or "")[:160],
    }


def virustotal_submit_url(value, api_key):
    """Submit a URL only after the caller explicitly opts in on the form."""
    parsed = urlsplit(value if "://" in value else f"https://{value}")
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return {"source": "VirusTotal", "status": "Not checked", "stats": {}, "engines": []}
    submitted_url = urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path or "/", parsed.query, ""))
    try:
        response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers={"x-apikey": api_key},
            data={"url": submitted_url},
            timeout=(3, 10),
            allow_redirects=False,
        )
    except requests.RequestException:
        return {"source": "VirusTotal", "status": "Unavailable", "stats": {}, "engines": []}
    if response.status_code not in {200, 201, 202}:
        return {"source": "VirusTotal", "status": "Unavailable", "http_status": response.status_code, "stats": {}, "engines": []}
    try:
        analysis_id = response.json().get("data", {}).get("id")
    except (ValueError, AttributeError):
        analysis_id = None
    if not isinstance(analysis_id, str) or not analysis_id:
        return {"source": "VirusTotal", "status": "Unavailable", "stats": {}, "engines": []}
    return {"source": "VirusTotal", "status": "Submitted", "analysis_id": str(analysis_id or "")[:200], "stats": {}, "engines": []}


def virustotal_submit_file(filename, content, api_key):
    """Upload a file only after explicit consent; VirusTotal may retain/share submissions."""
    try:
        response = requests.post(
            "https://www.virustotal.com/api/v3/files",
            headers={"x-apikey": api_key},
            files={"file": (PurePath(filename).name or "uploaded-file", content)},
            timeout=(3, 25),
            allow_redirects=False,
        )
    except requests.RequestException:
        return {"source": "VirusTotal", "status": "Unavailable", "stats": {}, "engines": []}
    if response.status_code not in {200, 201, 202}:
        return {"source": "VirusTotal", "status": "Unavailable", "http_status": response.status_code, "stats": {}, "engines": []}
    try:
        analysis_id = response.json().get("data", {}).get("id")
    except (ValueError, AttributeError):
        analysis_id = None
    return {"source": "VirusTotal", "status": "Submitted", "analysis_id": str(analysis_id or "")[:200], "stats": {}, "engines": []}


def virustotal_file_analysis_status(analysis_id, api_key):
    """Check whether an explicitly submitted file analysis has finished."""
    if not api_key:
        return "Not configured"
    if not isinstance(analysis_id, str) or not analysis_id or len(analysis_id) > 200:
        return "Unavailable"
    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers={"x-apikey": api_key},
            timeout=(3, 8),
            allow_redirects=False,
        )
    except requests.RequestException:
        return "Unavailable"
    if response.status_code != 200:
        return "Unavailable"
    try:
        status = response.json().get("data", {}).get("attributes", {}).get("status")
    except (ValueError, AttributeError):
        return "Unavailable"
    return "Completed" if status == "completed" else "Submitted"


def virustotal_analysis_lookup(analysis_id, api_key):
    """Read verdict counts from the analysis explicitly submitted by the user."""
    unavailable = {"source": "CyberShield multi-engine", "status": "Unavailable", "stats": {}, "engines": []}
    if not api_key or not isinstance(analysis_id, str) or not analysis_id or len(analysis_id) > 200:
        return {**unavailable, "status": "Not configured" if not api_key else "Unavailable"}
    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers={"x-apikey": api_key}, timeout=(3, 8), allow_redirects=False,
        )
    except requests.RequestException:
        return unavailable
    if response.status_code != 200:
        return {**unavailable, "http_status": response.status_code}
    try:
        attributes = response.json().get("data", {}).get("attributes", {})
        if attributes.get("status") != "completed":
            return {**unavailable, "status": "Submitted"}
        stats = attributes.get("stats", {})
        raw_results = attributes.get("results", {})
    except (ValueError, AttributeError):
        return unavailable
    if not isinstance(stats, dict) or not isinstance(raw_results, dict):
        return unavailable
    engines = []
    for key, item in raw_results.items():
        if not isinstance(item, dict):
            continue
        category = str(item.get("category") or "unrated").lower()
        engines.append({
            "name": str(item.get("engine_name") or key)[:100],
            "category": category,
            "result": str(item.get("result") or "No verdict returned")[:240],
        })
    order = {"malicious": 0, "suspicious": 1, "harmless": 2, "undetected": 3}
    engines.sort(key=lambda item: (order.get(item["category"], 4), item["name"].casefold()))
    clean_stats = {str(key): max(0, int(count)) for key, count in stats.items() if isinstance(count, int) and not isinstance(count, bool)}
    return {"source": "CyberShield multi-engine", "status": "Report found", "stats": clean_stats, "engines": engines[:120]}


def apply_url_threat_intel(result, threat_intel):
    result["virustotal"] = threat_intel
    if threat_intel["status"] == "Report found":
        stats = threat_intel["stats"]
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values())
        result["facts"]["VirusTotal detections"] = f"{malicious} malicious / {total} engines; {suspicious} suspicious"
        if malicious:
            result["risk"] = "Critical" if malicious >= 10 else "High"
            result["label"] = "CyberShield multi-engine scan found malicious results"
            result["summary"] = f"CyberShield's multi-engine scan returned {malicious} malicious and {suspicious} suspicious verdict(s) from {total} engines. Review the vendor results below; reports can change over time."
            result["recommendations"].insert(0, "Do not open or share this URL. Block it where appropriate and verify the alert through your security process.")
        elif suspicious:
            result["risk"] = "Medium" if result["risk"] not in {"High", "Critical"} else result["risk"]
            result["label"] = "CyberShield multi-engine scan found suspicious results"
            result["summary"] = f"CyberShield's multi-engine scan returned {suspicious} suspicious verdict(s) and no malicious verdict from {total} engines. This is not a definitive verdict."
        else:
            if result.get("risk") in {"Normal", "Info"}:
                result["summary"] = f"No malicious or suspicious verdicts were returned in this multi-engine report ({total} results). This does not guarantee that the URL is safe."
                result["label"] = "No malicious or suspicious vendor verdicts"
    elif threat_intel["status"] == "Submitted":
        result["url_local_summary"] = result.get("summary", "")
        result["facts"]["VirusTotal reputation"] = "Submitted for provider analysis; detections are not ready yet."
        result["indicators"].insert(0, "The URL was submitted after you selected the multi-engine scan. Results are still processing.")
        result["summary"] = "The URL was submitted for a multi-engine scan. Vendor results will appear here when processing finishes."
    elif threat_intel["status"] == "No prior report":
        result["facts"]["VirusTotal reputation"] = "No existing URL report returned for this lookup; this request did not submit it."
    elif threat_intel["status"] == "Not configured":
        result["facts"]["VirusTotal reputation"] = "Not checked — optional API key is not configured."
    else:
        result["facts"]["VirusTotal reputation"] = f"Lookup {threat_intel['status'].lower()}; external reputation is unknown."
    result["facts"].pop("CVSS Base score", None)
    result["facts"].pop("Threat-intelligence source", None)


def analyze_url_live(value):
    result = analyze_url(value)
    api_key = current_app.config.get("VIRUSTOTAL_API_KEY", "")
    if request.form.get("vt_submit_url") == "yes" and api_key:
        threat_intel = virustotal_submit_url(value, api_key)
    else:
        threat_intel = virustotal_lookup("urls", value, api_key)
    apply_url_threat_intel(result, threat_intel)
    try:
        site = inspect_public_site(value)
    except Exception:
        current_app.logger.exception("Public page inspection failed for URL scan")
        result["facts"] = concise_url_facts(result["facts"])
        result["indicators"].append("The public page review could not be completed.")
        result["site_explanation"] = "The limited read-only page request did not complete."
        result["explanation"] = (
            "CyberShield submitted this URL for a multi-engine scan after you selected the option, but could not finish the page review."
            if threat_intel["status"] == "Submitted" else
            "CyberShield checked the URL structure and looked up an existing multi-engine report when configured. A missing report does not mean the URL is safe."
        )
        result["recommendations"] = list(dict.fromkeys(result["recommendations"]))[:3]
        return result

    result["facts"].update(site["facts"])
    result["facts"] = concise_url_facts(result["facts"])
    result["indicators"] = [
        item for item in result["indicators"]
        if "scheme" not in item.lower() and "live threat-intelligence lookup was performed" not in item.lower()
    ]
    result["indicators"].extend(site["indicators"])
    result["recommendations"].extend(site["recommendations"])
    result["site_explanation"] = site["explanation"]
    result["explanation"] = (
        "CyberShield checked URL structure and limited public page details, and submitted the URL for a multi-engine scan after you selected the option. Results may still be processing."
        if threat_intel["status"] == "Submitted" else
        "CyberShield checked URL structure and limited public page details, and looked up an existing multi-engine report when configured. A missing report is not a safety verdict."
    )
    result["redirect_chain"] = site["redirect_chain"]
    result["social_links"] = site["social_links"]
    result["social_links_truncated"] = site["social_links_truncated"]
    result["social_links_checked"] = site["social_links_checked"]
    result["social_links_incomplete"] = site["social_links_incomplete"]
    result["recommendations"] = list(dict.fromkeys(result["recommendations"]))[:3]
    if site.get("password_form_over_http") and threat_intel["status"] != "Submitted" and threat_intel.get("stats", {}).get("malicious", 0) == 0:
        result["risk"] = "High"
        result["label"] = "Password form served without HTTPS"
        result["summary"] = "The page includes a password field but its final destination is not using HTTPS."
        result["recommendations"].insert(0, "Do not enter a password on this page. Verify the correct HTTPS address independently.")
    return result


def apply_file_virustotal_result(result, report):
    result["virustotal"] = report
    result["summary"] = result["summary"].replace(
        "no antivirus or live reputation scan was performed.",
        "no local antivirus scan was performed.",
    )
    result["explanation"] = result["explanation"].replace(
        "or run antivirus checks", "or run a local antivirus scan"
    )
    if report["status"] == "Submitted":
        result["facts"]["CyberShield multi-engine analysis"] = "Submitted; vendor results are still processing."
        result["facts"]["Antivirus / file reputation"] = "Local antivirus was not run; the external multi-engine analysis is processing."
        result["summary"] += " The file was submitted through CyberShield's optional multi-engine analysis; vendor counts are not ready yet."
        result["analysis_scope"] = (
            "Static local inspection plus an explicitly consented external multi-engine file analysis. "
            "The connected service may retain or share submitted samples; vendor analysis can take time to complete."
        )
        return
    if report["status"] != "Report found":
        result["facts"]["Antivirus / file reputation"] = "Local antivirus was not run; no completed multi-engine vendor report is available."
        result["facts"]["CyberShield multi-engine analysis"] = (
            "No existing hash report; this request did not upload the file." if report["status"] == "No prior report" else
            "Not enabled — the optional scanning service is not configured." if report["status"] == "Not configured" else
            f"Lookup {report['status'].lower()}; external reputation is unknown."
        )
        return
    stats = report["stats"]
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    total = sum(stats.values())
    undetected = stats.get("undetected", 0)
    other = max(0, total - malicious - suspicious - harmless - undetected)
    result["facts"]["CyberShield multi-engine results"] = (
        f"{malicious} malicious; {suspicious} suspicious; {harmless} harmless; "
        f"{undetected} undetected; {other} other/unavailable / {total} vendor results"
    )
    result["facts"]["Antivirus / file reputation"] = "Local antivirus was not run; see CyberShield's connected vendor results."
    result["analysis_scope"] = (
        "Static local inspection plus the latest connected multi-engine report looked up by SHA-256. "
        "For this hash lookup, file bytes were not uploaded or executed; vendor results are external provider data."
    )
    if malicious:
        result["risk"] = "Critical" if malicious >= 10 else "High"
        result["label"] = "CyberShield detected malicious vendor verdicts"
        result["summary"] += f" CyberShield's connected multi-engine results show {malicious} malicious and {suspicious} suspicious verdict(s) from {total} engine results."
        result["recommendations"].insert(0, "Do not open or run this file. Isolate it using your organization's approved process and review the provider verdicts.")
    elif suspicious:
        if result["risk"] not in {"High", "Critical"}:
            result["risk"] = "Medium"
        result["label"] = "CyberShield found suspicious vendor verdicts"
        result["summary"] += f" CyberShield's connected multi-engine results show {suspicious} suspicious verdict(s), with no malicious verdict, from {total} engine results."
    elif total > 0:
        result["label"] = "No malicious detections reported"
        result["summary"] += (
            f" CyberShield's connected multi-engine analysis returned {undetected} undetected, "
            f"{harmless} harmless, and {other} other/unavailable results out of {total} vendor results; "
            "no malicious or suspicious verdicts were returned. This does not guarantee safety."
        )
        result["facts"]["CyberShield verdict"] = (
            f"No malicious or suspicious verdicts; {undetected} undetected and {other} other/unavailable. "
            "Not an absolute safety guarantee."
        )
    else:
        result["facts"]["CyberShield verdict"] = "No engine results were returned; file reputation remains unknown."
    result["explanation"] += " Connected vendor data is shown separately from CyberShield's local static checks; neither result alone guarantees safety."


WINDOWS_AGENT_EVENT_RULES = {
    ("security", 4608): ("Windows startup", None, None),
    ("security", 4609): ("Windows shutdown", None, None),
    ("security", 4616): ("Windows system time changed", None, None),
    ("security", 4624): ("Windows sign-in succeeded", None, None),
    ("security", 4625): ("Windows sign-in failed", None, None),
    ("security", 4634): ("Windows account logged off", None, None),
    ("security", 4647): ("Windows user initiated logoff", None, None),
    ("security", 4648): ("Windows sign-in used explicit credentials", None, None),
    ("security", 4672): ("Windows special privileges assigned", None, None),
    ("security", 4688): ("Windows process created", None, None),
    ("security", 4689): ("Windows process exited", None, None),
    ("security", 4697): ("Windows service installed", "High", "Review the service name, executable path, and installer account."),
    ("security", 4698): ("Windows scheduled task created", "Medium", "Review the task action, trigger, and creator."),
    ("security", 4699): ("Windows scheduled task deleted", None, None),
    ("security", 4700): ("Windows scheduled task enabled", None, None),
    ("security", 4701): ("Windows scheduled task disabled", None, None),
    ("security", 4702): ("Windows scheduled task updated", None, None),
    ("security", 4719): ("Windows audit policy changed", "High", "Review the changed audit settings and the account that made the change."),
    ("security", 4720): ("Windows user account created", None, None),
    ("security", 4722): ("Windows user account enabled", None, None),
    ("security", 4723): ("Windows account password change attempted", None, None),
    ("security", 4724): ("Windows password reset attempt", None, None),
    ("security", 4725): ("Windows user account disabled", None, None),
    ("security", 4726): ("Windows user account deleted", None, None),
    ("security", 4727): ("Windows global security group created", None, None),
    ("security", 4728): ("Windows member added to global security group", None, None),
    ("security", 4732): ("Windows local security group membership changed", None, None),
    ("security", 4733): ("Windows member removed from local security group", None, None),
    ("security", 4735): ("Windows local security group changed", None, None),
    ("security", 4737): ("Windows global security group changed", None, None),
    ("security", 4739): ("Windows domain policy changed", None, None),
    ("security", 4740): ("Windows account locked out", None, None),
    ("security", 4742): ("Windows computer account changed", None, None),
    ("security", 4754): ("Windows universal security group created", None, None),
    ("security", 4755): ("Windows universal security group changed", None, None),
    ("security", 4756): ("Windows member added to universal security group", None, None),
    ("security", 4767): ("Windows account unlocked", None, None),
    ("security", 4768): ("Windows Kerberos TGT requested", None, None),
    ("security", 4769): ("Windows Kerberos service ticket requested", None, None),
    ("security", 4771): ("Windows Kerberos pre-authentication failed", None, None),
    ("security", 4776): ("Windows NTLM credential validation", None, None),
    ("security", 4799): ("Windows local group membership enumerated", None, None),
    ("security", 4825): ("Windows account denied access to Remote Desktop", None, None),
    ("security", 4657): ("Windows registry value changed", None, None),
    ("security", 4656): ("Windows object handle requested", None, None),
    ("security", 4660): ("Windows object deleted", None, None),
    ("security", 4662): ("Windows directory service object operation", None, None),
    ("security", 4663): ("Windows object access audited", None, None),
    ("security", 4670): ("Windows object permissions changed", None, None),
    ("security", 4738): ("Windows user account changed", None, None),
    ("security", 4741): ("Windows computer account created", None, None),
    ("security", 4743): ("Windows computer account deleted", None, None),
    ("security", 4778): ("Windows session reconnected", None, None),
    ("security", 4779): ("Windows session disconnected", None, None),
    ("security", 4800): ("Windows workstation locked", None, None),
    ("security", 4801): ("Windows workstation unlocked", None, None),
    ("security", 4946): ("Windows Firewall rule added", None, None),
    ("security", 4947): ("Windows Firewall rule changed", None, None),
    ("security", 4948): ("Windows Firewall rule deleted", None, None),
    ("security", 4956): ("Windows Firewall profile changed", None, None),
    ("security", 5024): ("Windows Firewall service started", None, None),
    ("security", 5025): ("Windows Firewall service stopped", "High", "Confirm the firewall stop was authorized and restore the intended firewall state."),
    ("security", 5033): ("Windows Firewall driver started", None, None),
    ("security", 5034): ("Windows Firewall driver stopped", "High", "Confirm the firewall driver stop was authorized and restore the intended firewall state."),
    ("security", 5152): ("Windows Firewall blocked a network packet", None, None),
    ("security", 5153): ("Windows Firewall blocked a packet with a restrictive filter", None, None),
    ("security", 5154): ("Windows Firewall allowed an application to listen on a port", None, None),
    ("security", 5155): ("Windows Firewall blocked an application from listening on a port", None, None),
    ("security", 5156): ("Windows Firewall allowed a network connection", None, None),
    ("security", 5157): ("Windows Firewall blocked a network connection", None, None),
    ("security", 5158): ("Windows Firewall allowed a local port bind", None, None),
    ("security", 5159): ("Windows Firewall blocked a local port bind", None, None),
    ("security", 1102): ("Windows Security audit log cleared", "High", "The Windows Security audit log was cleared. Review the device and account activity."),
    ("system", 41): ("Windows restarted without a clean shutdown", None, None),
    ("system", 1074): ("Windows shutdown or restart initiated", None, None),
    ("system", 6005): ("Windows Event Log service started", None, None),
    ("system", 6006): ("Windows Event Log service stopped", None, None),
    ("system", 6008): ("Windows detected an unexpected shutdown", None, None),
    ("system", 7034): ("Windows service terminated unexpectedly", None, None),
    ("system", 7036): ("Windows service state changed", None, None),
    ("system", 7040): ("Windows service startup type changed", None, None),
    ("system", 7045): ("Windows service installed", None, None),
    ("microsoft-windows-windows defender/operational", 1116): ("Microsoft Defender threat detected", "High", "Microsoft Defender reported a threat on this device. Review the threat in Windows Security."),
    ("microsoft-windows-windows defender/operational", 1117): ("Microsoft Defender action recorded", None, None),
    ("microsoft-windows-windows defender/operational", 1118): ("Microsoft Defender threat action failed", "High", "Defender reported that a threat remediation action failed. Review Windows Security and the original event."),
    ("microsoft-windows-windows defender/operational", 1119): ("Microsoft Defender critical threat action failure", "Critical", "Defender reported a critical remediation failure. Review Windows Security and the original event immediately."),
    ("microsoft-windows-windows defender/operational", 5001): ("Microsoft Defender real-time protection disabled", "High", "Review whether disabling real-time protection was authorized and restore the intended protection state."),
    ("microsoft-windows-windows defender/operational", 5004): ("Microsoft Defender protection configuration changed", None, None),
    ("microsoft-windows-windows defender/operational", 5007): ("Microsoft Defender configuration changed", "Medium", "Review the old and new Defender settings in Windows Event Viewer."),
    ("microsoft-windows-windows defender/operational", 5010): ("Microsoft Defender antivirus scanning disabled", "High", "Review whether disabling antivirus scanning was authorized and restore the intended protection state."),
    ("microsoft-windows-windows defender/operational", 5012): ("Microsoft Defender antispyware scanning disabled", "High", "Review whether disabling antispyware scanning was authorized and restore the intended protection state."),
    ("windows powershell", 400): ("Windows PowerShell engine started", None, None),
    ("windows powershell", 403): ("Windows PowerShell engine stopped", None, None),
    ("windows powershell", 600): ("Windows PowerShell provider started", None, None),
    ("windows powershell", 800): ("Windows PowerShell pipeline activity", None, None),
    ("microsoft-windows-powershell/operational", 4103): ("PowerShell module logging event", None, None),
    ("microsoft-windows-powershell/operational", 4104): ("PowerShell script block logging event", None, None),
    ("microsoft-windows-powershell/operational", 4105): ("PowerShell script block started", None, None),
    ("microsoft-windows-powershell/operational", 4106): ("PowerShell script block completed", None, None),
    ("microsoft-windows-windows firewall with advanced security/firewall", 2004): ("Windows Firewall rule added", None, None),
    ("microsoft-windows-windows firewall with advanced security/firewall", 2005): ("Windows Firewall rule modified", None, None),
    ("microsoft-windows-windows firewall with advanced security/firewall", 2006): ("Windows Firewall rule deleted", None, None),
    ("microsoft-windows-terminalservices-localsessionmanager/operational", 21): ("Remote Desktop session logon succeeded", None, None),
    ("microsoft-windows-terminalservices-localsessionmanager/operational", 22): ("Remote Desktop shell started", None, None),
    ("microsoft-windows-terminalservices-localsessionmanager/operational", 23): ("Remote Desktop session logged off", None, None),
    ("microsoft-windows-terminalservices-localsessionmanager/operational", 24): ("Remote Desktop session disconnected", None, None),
    ("microsoft-windows-terminalservices-localsessionmanager/operational", 25): ("Remote Desktop session reconnected", None, None),
    ("microsoft-windows-terminalservices-remoteconnectionmanager/operational", 1149): ("Remote Desktop user authentication succeeded", None, None),
}

LINUX_AUDIT_EVENT_TYPES = {
    1100: "USER_AUTH", 1101: "USER_ACCT", 1102: "USER_MGMT", 1103: "CRED_ACQ",
    1104: "CRED_DISP", 1105: "USER_START", 1106: "USER_END", 1107: "USER_AVC",
    1108: "USER_CHAUTHTOK", 1109: "USER_ERR", 1110: "CRED_REFR", 1111: "USYS_CONFIG",
    1112: "USER_LOGIN", 1113: "USER_LOGOUT", 1114: "ADD_USER", 1115: "DEL_USER",
    1116: "ADD_GROUP", 1117: "DEL_GROUP", 1118: "DAC_CHECK", 1119: "CHGRP_ID",
    1122: "USER_SELINUX_ERR", 1123: "USER_CMD", 1124: "USER_TTY", 1125: "CHUSER_ID",
    1126: "GRP_AUTH", 1127: "MAC_CHECK", 1128: "ACCT_LOCK", 1129: "ACCT_UNLOCK",
    1135: "SERVICE_START", 1136: "SERVICE_STOP", 1300: "SYSCALL", 1302: "PATH",
    1303: "IPC", 1304: "SOCKETCALL", 1305: "CONFIG_CHANGE", 1306: "SOCKADDR",
    1307: "CWD", 1309: "EXECVE", 1312: "MQ_OPEN", 1313: "MQ_SENDRECV",
    1314: "MQ_NOTIFY", 1315: "MQ_GETSETATTR", 1316: "KERNEL_OTHER", 1317: "FD_PAIR",
    1318: "OBJ_PID", 1319: "TTY", 1320: "EOE", 1321: "BPRM_FCAPS", 1322: "CAPSET",
    1323: "MMAP", 1324: "NETFILTER_PKT", 1325: "NETFILTER_CFG", 1326: "SECCOMP",
    1327: "PROCTITLE", 1330: "KERN_MODULE", 1400: "AVC",
}

POSIX_AGENT_EVENT_RULES = {
    "linux": {
        ("linux/systemd journal", 1001): ("SSH sign-in succeeded", None, None),
        ("linux/systemd journal", 1002): ("SSH sign-in failed", None, None),
        ("linux/systemd journal", 1003): ("Sudo authentication failed", None, None),
        ("linux/systemd journal", 1004): ("Privileged command invoked through sudo", None, None),
        ("linux/systemd journal", 1005): ("Sudo session opened", None, None),
        ("linux/systemd journal", 1006): ("Sudo session closed", None, None),
        **{("linux/auditd", event_id): (f"Linux audit {event_type} record", None, None)
           for event_id, event_type in LINUX_AUDIT_EVENT_TYPES.items()},
    },
    "macos": {
        ("macos/unified log", 1001): ("SSH sign-in succeeded", None, None),
        ("macos/unified log", 1002): ("SSH sign-in failed", None, None),
        ("macos/unified log", 1003): ("Sudo authentication failed", None, None),
        ("macos/unified log", 1004): ("Privileged command invoked through sudo", None, None),
        ("macos/unified log", 1005): ("Sudo session opened", None, None),
        ("macos/unified log", 1006): ("Sudo session closed", None, None),
    },
}

MITRE_ATTACK_TECHNIQUES = {
    "T1110.001": {
        "name": "Password Guessing",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Initial Access / Persistence / Privilege Escalation / Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
    "T1548.003": {
        "name": "Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1548/003/",
    },
    "T1053.005": {
        "name": "Scheduled Task",
        "tactic": "Execution / Persistence / Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1053/005/",
    },
    "T1543.003": {
        "name": "Windows Service",
        "tactic": "Persistence / Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1543/003/",
    },
    "T1685.005": {
        "name": "Clear Windows Event Logs",
        "tactic": "Defense Impairment",
        "url": "https://attack.mitre.org/techniques/T1685/005/",
    },
}


def mitre_attack_mappings(platform, event_id, event_name="", alert_text=""):
    """Return conservative, evidence-based ATT&CK candidates for endpoint events."""
    platform = str(platform or "").strip().lower()
    try:
        event_id = int(event_id)
    except (TypeError, ValueError):
        return []
    name = str(event_name or "").strip().casefold()
    alert = str(alert_text or "").casefold()
    technique_ids = []

    # Correlation rules require five failures from one source before mapping
    # authentication activity to password guessing / valid-account use.
    if "five failed" in alert or "after at least five failed" in alert:
        technique_ids.append("T1110.001")
    if "sign-in succeeded after" in alert or "sign-in succeeded after" in alert or "signin succeeded after" in alert:
        technique_ids.append("T1078")

    if platform == "windows":
        if event_id == 1102:
            technique_ids.append("T1685.005")
        elif event_id == 4698:
            technique_ids.append("T1053.005")
        elif event_id == 4697 or (event_id == 7045 and "service installed" in name):
            technique_ids.append("T1543.003")
    elif platform in {"linux", "macos"}:
        if event_id == 1004 and ("sudo" in name or "privileged command" in name):
            technique_ids.append("T1548.003")
        elif platform == "macos" and name in {"aue_sudo", "sudo"}:
            technique_ids.append("T1548.003")

    return [dict(MITRE_ATTACK_TECHNIQUES[technique_id], id=technique_id,
                 evidence="Candidate mapping from this event and its local correlation rule; validate the source event and context.")
            for technique_id in dict.fromkeys(technique_ids)]


MITRE_LOG_EVIDENCE = {
    "T1110.001": "At least five authentication failures from the same parsed source occurred within five minutes.",
    "T1078": "At least five failures from the same parsed source preceded this successful authentication within ten minutes.",
    "T1685.005": "The supplied Windows Security log identifies Event ID 1102 (audit log cleared).",
    "T1053.005": "The supplied Windows Security log identifies Event ID 4698 (scheduled task created).",
    "T1543.003": "The supplied Windows log identifies Event ID 4697 or 7045 (service installed).",
    "T1548.003": "The supplied log records a sudo command invocation.",
}


def enrich_log_mitre_attack(result):
    """Attach conservative ATT&CK candidates derived from parsed log evidence."""
    mapped_count = 0
    for event in result.get("log_events", []):
        technique_ids = event.pop("mitre_attack_ids", [])
        event["mitre_attack"] = [
            dict(
                MITRE_ATTACK_TECHNIQUES[technique_id],
                id=technique_id,
                evidence=MITRE_LOG_EVIDENCE[technique_id],
            )
            for technique_id in technique_ids
            if technique_id in MITRE_ATTACK_TECHNIQUES and technique_id in MITRE_LOG_EVIDENCE
        ]
        mapped_count += len(event["mitre_attack"])
    result["mitre_attack_mapping_count"] = mapped_count
    if mapped_count:
        result["summary"] += f" MITRE ATT&CK candidate mappings: {mapped_count}."
    return result


def _parse_agent_time(value):
    if not isinstance(value, str) or len(value) > 48:
        raise ValueError("Invalid event timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("Invalid event timestamp.") from error
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _agent_is_online(last_seen_at, now=None):
    if not last_seen_at:
        return False
    now = now or datetime.now(timezone.utc)
    try:
        seen = last_seen_at if isinstance(last_seen_at, datetime) else datetime.fromisoformat(str(last_seen_at).replace("Z", "+00:00"))
    except ValueError:
        return False
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=timezone.utc)
    return timedelta(0) <= now - seen.astimezone(timezone.utc) <= timedelta(seconds=90)


def _agent_version_at_least(value, minimum):
    def parts(version):
        match = re.match(r"^v?(\d+(?:\.\d+){0,3})", str(version or ""))
        return tuple(int(part) for part in match.group(1).split(".")) if match else ()
    current, required = parts(value), parts(minimum)
    if not current or not required:
        return False
    width = max(len(current), len(required))
    return current + (0,) * (width - len(current)) >= required + (0,) * (width - len(required))


def _agent_release_versions():
    agent_dir = Path(__file__).resolve().parent / "agent"
    patterns = {
        "windows": re.compile(r"(?m)^\$AgentVersion\s*=\s*'([^']+)'"),
        "linux": re.compile(r'(?m)^VERSION\s*=\s*"([^"]+)"'),
        "macos": re.compile(r'(?m)^VERSION\s*=\s*"([^"]+)"'),
    }
    filenames = {"windows": "windows_agent.ps1", "linux": "linux_agent.py", "macos": "macos_agent.py"}
    versions = {}
    for platform, filename in filenames.items():
        try:
            source = (agent_dir / filename).read_text(encoding="utf-8")
        except OSError:
            versions[platform] = "unknown"
            continue
        match = patterns[platform].search(source)
        versions[platform] = match.group(1) if match else "unknown"
    return versions


def _normalize_policy_domains(value):
    """Accept exact DNS hostnames only; policies never contain URLs or commands."""
    if not isinstance(value, str):
        raise ValueError("Enter one hostname per line.")
    domains = []
    for raw_line in value.splitlines():
        hostname = raw_line.strip().rstrip(".")
        if not hostname or hostname.startswith("#"):
            continue
        if any(char in hostname for char in ("/", "\\", "*", "?", "@", ":")):
            raise ValueError("Enter hostnames only, without URL paths, ports, or wildcards.")
        try:
            normalized = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError as error:
            raise ValueError("A hostname contains invalid international characters.") from error
        if len(normalized) > 253 or "." not in normalized:
            raise ValueError("Enter a fully qualified hostname such as example.com.")
        labels = normalized.split(".")
        if any(
            not label or len(label) > 63 or not label[0].isalnum() or not label[-1].isalnum()
            or any(not (char.isalnum() or char == "-") for char in label)
            for label in labels
        ) or len(labels[-1]) < 2:
            raise ValueError("One or more hostnames are invalid.")
        try:
            ipaddress.ip_address(normalized)
        except ValueError:
            pass
        else:
            raise ValueError("Enter domain names, not IP addresses.")
        if normalized not in domains:
            domains.append(normalized)
    if not domains:
        raise ValueError("Enter at least one hostname to block.")
    if len(domains) > 50:
        raise ValueError("A policy can contain at most 50 hostnames.")
    return domains


def _effective_domain_policy(db, agent_id):
    policies = db.execute(
        "SELECT id, domains_json, action FROM endpoint_domain_policies "
        "WHERE agent_id = ? AND active = TRUE ORDER BY id",
        (agent_id,),
    ).fetchall()
    entries = []
    actions_by_domain = {}
    for policy in policies:
        try:
            policy_domains = json.loads(policy["domains_json"])
        except (TypeError, json.JSONDecodeError):
            policy_domains = []
        if not isinstance(policy_domains, list):
            policy_domains = []
        action = policy["action"] if policy["action"] in {"allow", "warning", "block"} else "block"
        for domain in policy_domains:
            if isinstance(domain, str):
                # Last created matching rule wins for this device and hostname.
                actions_by_domain[domain] = action
        entries.append({"id": policy["id"], "domains": policy_domains, "action": action})
    revision = hashlib.sha256(
        json.dumps(entries, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()[:24]
    domain_actions = [
        {"domain": domain, "action": action}
        for domain, action in actions_by_domain.items()
    ]
    return {
        "revision": revision,
        "blocked_domains": [item["domain"] for item in domain_actions if item["action"] == "block"],
        "warning_domains": [item["domain"] for item in domain_actions if item["action"] == "warning"],
        "allowed_domains": [item["domain"] for item in domain_actions if item["action"] == "allow"],
        "domain_actions": domain_actions,
    }


def _agent_spl_filter(query, is_admin, record_id_expression):
    """Compile safe search/where predicates from the supported SPL-style subset."""
    query = str(query or "").strip()
    if not query:
        return "", []
    tokens = shlex.split(query)

    fields = {
        "event_id": "CAST(events.event_id AS TEXT)",
        "event": "events.event_name",
        "event_name": "events.event_name",
        "source": "events.channel",
        "channel": "events.channel",
        "log_source": "events.channel",
        "record_id": record_id_expression,
        "device": "agents.name",
        "host": "agents.name",
        "platform": "agents.platform",
        "severity": "COALESCE(events.alert_level, 'Info')",
        "source_ip": "events.source_ip",
        "src_ip": "events.source_ip",
        "destination_ip": "events.destination_ip",
        "dest_ip": "events.destination_ip",
        "source_port": "CAST(events.source_port AS TEXT)",
        "src_port": "CAST(events.source_port AS TEXT)",
        "destination_port": "CAST(events.destination_port AS TEXT)",
        "dest_port": "CAST(events.destination_port AS TEXT)",
        "protocol": "events.network_protocol",
        "direction": "events.network_direction",
        "alert": "COALESCE(events.alert_text, '')",
        "details": "COALESCE(events.alert_text, '')",
    }
    searchable = [
        "events.event_name", "events.channel", "events.source_ref", "agents.name", "agents.platform",
        "COALESCE(events.alert_text, '')", "COALESCE(events.source_ip, '')",
        "COALESCE(events.destination_ip, '')", "COALESCE(events.network_protocol, '')",
        "COALESCE(events.network_direction, '')", "CAST(events.event_id AS TEXT)",
        "COALESCE(events.alert_level, 'Info')",
    ]
    if is_admin:
        fields["account"] = "users.email"
        fields["user"] = "users.email"
        searchable.append("users.email")

    clauses = []
    parameters = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token.casefold() == "and":
            index += 1
            continue
        if token.casefold() == "or" or token == "|":
            raise ValueError("This display filter supports AND, not OR or pipe commands.")
        if "=" in token:
            field, value = token.split("=", 1)
            operator = "="
            index += 1
        elif index + 2 < len(tokens) and tokens[index + 1].casefold() == "contains":
            field, operator, value = token, "contains", tokens[index + 2]
            index += 3
        else:
            field, operator, value = "", "contains", token
            index += 1
        field = field.casefold()
        if field and field not in fields:
            raise ValueError(f"Unknown field '{field}'. Check the supported fields below the filter.")
        if not value:
            raise ValueError("Add a value after the filter field.")
        if field:
            expression = fields[field]
            if operator == "=":
                clauses.append(f"LOWER(COALESCE({expression}, '')) = LOWER(?)")
                parameters.append(value)
            else:
                clauses.append(f"LOWER(COALESCE({expression}, '')) LIKE LOWER(?)")
                parameters.append(f"%{value}%")
        else:
            clauses.append("(" + " OR ".join(
                f"LOWER(COALESCE({expression}, '')) LIKE LOWER(?)" for expression in searchable
            ) + ")")
            parameters.extend([f"%{value}%"] * len(searchable))
    if not clauses:
        return "", []
    return " AND ".join(clauses), parameters


def _agent_spl_query(query, is_admin, record_id_expression):
    """Parse a small, documented SPL-style subset without evaluating user code."""
    query = str(query or "").strip()
    if len(query) > 256:
        raise ValueError("Filter is too long (maximum 256 characters).")
    segments = []
    current = []
    quote = None
    escaped = False
    for character in query:
        if escaped:
            current.append(character)
            escaped = False
        elif character == "\\" and quote:
            current.append(character)
            escaped = True
        elif quote:
            current.append(character)
            if character == quote:
                quote = None
        elif character in ("'", '"'):
            quote = character
            current.append(character)
        elif character == "|":
            segments.append("".join(current).strip())
            current = []
        else:
            current.append(character)
    if quote:
        raise ValueError("Check the quotes in your filter.")
    segments.append("".join(current).strip())

    filter_text = ""
    display_fields = None
    sort_column = "events.id"
    sort_direction = "DESC"
    # Keep a wider default window so high-volume firewall events are less
    # likely to crowd authentication and other security events out of the feed.
    row_limit = 2000
    stats_by = None
    pipeline_modifiers = []
    display_aliases = {
        "device": "device", "host": "device",
        "platform": "platform",
        "account": "account_email", "user": "account_email",
        "event_id": "event_id", "source": "log_source", "channel": "log_source", "log_source": "log_source",
        "record_id": "record_id", "event": "event_name", "event_name": "event_name",
        "source_ip": "source_ip", "src_ip": "source_ip",
        "destination_ip": "destination_ip", "dest_ip": "destination_ip",
        "source_port": "source_port", "src_port": "source_port",
        "destination_port": "destination_port", "dest_port": "destination_port",
        "protocol": "network_protocol", "direction": "network_direction",
        "severity": "alert_level", "alert": "details", "details": "details",
        "mitre_attack": "mitre_attack",
        "event_time": "event_time", "_time": "event_time",
    }
    sort_fields = {
        "event_time": "events.event_time", "_time": "events.event_time",
        "event_id": "events.event_id", "severity": "COALESCE(events.alert_level, 'Info')",
        "device": "agents.name", "host": "agents.name", "platform": "agents.platform",
    }
    stats_fields = {
        "event_id": ("event_id", "CAST(events.event_id AS TEXT)"),
        "severity": ("severity", "COALESCE(events.alert_level, 'Info')"),
        "source_ip": ("source_ip", "events.source_ip"),
        "src_ip": ("source_ip", "events.source_ip"),
        "destination_ip": ("destination_ip", "events.destination_ip"),
        "dest_ip": ("destination_ip", "events.destination_ip"),
        "log_source": ("log_source", "events.channel"),
        "channel": ("log_source", "events.channel"),
        "event_name": ("event_name", "events.event_name"),
        "device": ("device", "agents.name"),
        "host": ("device", "agents.name"),
        "platform": ("platform", "agents.platform"),
        "protocol": ("protocol", "events.network_protocol"),
        "direction": ("direction", "events.network_direction"),
        "record_id": ("record_id", record_id_expression),
    }
    if is_admin:
        stats_fields["account"] = ("account", "users.email")

    for segment_index, segment in enumerate(segments):
        if not segment:
            continue
        try:
            tokens = shlex.split(segment)
        except ValueError as error:
            raise ValueError("Check the quotes in your filter.") from error
        if not tokens:
            continue
        command = tokens[0].casefold()
        if segment_index == 0 and command in {"search", "where"}:
            filter_text = segment[len(tokens[0]):].strip()
            continue
        if segment_index == 0 and command not in {"table", "sort", "head", "stats"}:
            filter_text = segment
            continue
        if command in {"search", "where"}:
            raise ValueError("Put search/where first, before the pipe commands.")
        if command == "table":
            pipeline_modifiers.append(command)
            raw_fields = segment[len(tokens[0]):].replace(",", " ").strip()
            try:
                requested = [item.casefold() for item in shlex.split(raw_fields)]
            except ValueError as error:
                raise ValueError("Check the table field names and quotes.") from error
            if not requested:
                raise ValueError("Add one or more field names after table.")
            unknown = [field for field in requested if field not in display_aliases or (field in {"account", "user"} and not is_admin)]
            if unknown:
                raise ValueError(f"Unsupported table field: {unknown[0]}.")
            display_fields = list(dict.fromkeys(display_aliases[field] for field in requested))
        elif command == "sort":
            pipeline_modifiers.append(command)
            if len(tokens) != 2:
                raise ValueError("Use sort -_time or sort event_id.")
            field_token = tokens[1]
            sort_direction = "DESC" if field_token.startswith("-") else "ASC"
            sort_name = field_token.lstrip("+-").casefold()
            if sort_name not in sort_fields:
                raise ValueError("Sort supports _time, event_time, event_id, severity, or device.")
            sort_column = sort_fields[sort_name]
        elif command == "head":
            pipeline_modifiers.append(command)
            if len(tokens) != 2 or not tokens[1].isdigit() or not 1 <= int(tokens[1]) <= 100:
                raise ValueError("head supports a number from 1 to 100.")
            row_limit = int(tokens[1])
        elif command == "stats":
            if segment_index != len(segments) - 1 or len(tokens) != 4 or tokens[1].casefold() != "count" or tokens[2].casefold() != "by":
                raise ValueError("Supported stats syntax is: stats count by event_id.")
            if pipeline_modifiers:
                raise ValueError("Use stats count by on its own after search/where; do not combine it with table, sort, or head yet.")
            field = tokens[3].casefold()
            if field not in stats_fields:
                raise ValueError("stats count by supports event_id, severity, IP, log_source, event_name, device, protocol, direction, or record_id.")
            stats_by = stats_fields[field]
        else:
            raise ValueError(f"Unsupported SPL command '{tokens[0]}'. Try search, table, sort, head, or stats count by.")

    if filter_text:
        filter_sql, filter_parameters = _agent_spl_filter(filter_text, is_admin, record_id_expression)
    else:
        filter_sql, filter_parameters = "", []
    return {
        "filter_sql": filter_sql,
        "filter_parameters": filter_parameters,
        "display_fields": display_fields,
        "sort_column": sort_column,
        "sort_direction": sort_direction,
        "limit": row_limit,
        "stats_by": stats_by,
    }


def create_app():
    app = Flask(__name__, instance_relative_config=True)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    app.config.from_mapping(
        SECRET_KEY=load_secret_key(app.instance_path),
        DATABASE=os.path.join(app.instance_path, "cybershield.sqlite3"),
        DATABASE_URL=os.getenv("DATABASE_URL", "").strip(),
        BREVO_API_KEY=os.getenv("BREVO_API_KEY", "").strip(),
        BREVO_SENDER_EMAIL=os.getenv("BREVO_SENDER_EMAIL", "").strip(),
        VIRUSTOTAL_API_KEY=os.getenv("VIRUSTOTAL_API_KEY", "").strip(),
        GOOGLE_CLIENT_ID=os.getenv("GOOGLE_CLIENT_ID", "").strip(),
        GOOGLE_CLIENT_SECRET=os.getenv("GOOGLE_CLIENT_SECRET", "").strip(),
        GOOGLE_REDIRECT_URI=os.getenv("GOOGLE_REDIRECT_URI", "").strip(),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("SESSION_COOKIE_SECURE", "0") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(days=14),
        # Allow a 20 MB file plus multipart/form overhead.
        MAX_CONTENT_LENGTH=24 * 1024 * 1024,
    )
    app.teardown_appcontext(close_db)
    init_db(app)
    app.jinja_env.filters["ist_datetime"] = ist_datetime
    app.jinja_env.filters["risk_level"] = risk_level
    app.jinja_env.filters["module_label"] = display_module_name

    oauth = None
    if OAuth is None:
        app.logger.warning(
            "Google OAuth disabled: Authlib could not be imported (%s)",
            _OAUTH_IMPORT_ERROR or "unknown import error",
        )
    else:
        missing_google_oauth = [
            key
            for key in ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET")
            if not app.config[key]
        ]
        if missing_google_oauth:
            app.logger.warning(
                "Google OAuth disabled: missing or empty environment variable(s): %s",
                ", ".join(missing_google_oauth),
            )
        else:
            oauth = OAuth(app)
    if oauth is not None:
        oauth.register(
            name="google",
            client_id=app.config["GOOGLE_CLIENT_ID"],
            client_secret=app.config["GOOGLE_CLIENT_SECRET"],
            server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
            client_kwargs={"scope": "openid email profile"},
        )

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if session.get("user_id") and request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.before_request
    def expire_local_security_history():
        if app.config.get("DATABASE_URL") or request.endpoint in {"health", "static"}:
            return
        db = get_db()
        db.execute("DELETE FROM scans WHERE datetime(created_at) < datetime('now', '-24 hours')")
        db.execute("DELETE FROM endpoint_events WHERE datetime(created_at) < datetime('now', '-24 hours')")
        db.commit()

    @app.context_processor
    def add_template_helpers():
        user = get_current_user()
        return {
            "csrf_token": csrf_token,
            "current_user": user,
            "guest_scans_remaining": guest_scans_remaining() if user is None else None,
            "google_oauth_enabled": oauth is not None,
        }

    @app.get("/")
    def home():
        if not has_users():
            return redirect(url_for("setup"))
        user = get_current_user()
        if user is None:
            return redirect(url_for("login"))
        return redirect(url_for("dashboard"))

    @app.get("/auth/google")
    def google_login():
        if not has_users():
            return redirect(url_for("setup"))
        if oauth is None:
            flash("Google sign-in is not configured yet. You can use your email and password meanwhile.", "error")
            return redirect(url_for("login"))
        redirect_uri = app.config["GOOGLE_REDIRECT_URI"] or url_for("google_callback", _external=True, _scheme="https")
        return oauth.google.authorize_redirect(redirect_uri)

    @app.get("/auth/google/callback")
    def google_callback():
        if not has_users():
            return redirect(url_for("setup"))
        if oauth is None:
            return redirect(url_for("login"))
        try:
            token = oauth.google.authorize_access_token()
            profile = token.get("userinfo") or {}
            email = str(profile.get("email", "")).strip().lower()
            email_verified = profile.get("email_verified") is True or str(profile.get("email_verified", "")).lower() == "true"
            if not profile.get("sub") or not email_verified or not valid_email(email):
                flash("Google did not return a verified email address. Please sign in another way.", "error")
                return redirect(url_for("login"))
        except Exception:
            current_app.logger.exception("Google sign-in could not be completed")
            flash("Google sign-in could not be completed. Please try again or use your email and password.", "error")
            return redirect(url_for("login"))

        db = get_db()
        user = db.execute(
            "SELECT id, email, password_hash FROM users WHERE LOWER(email) = LOWER(?)", (email,)
        ).fetchone()
        if user is None:
            try:
                password_hash = generate_password_hash(secrets.token_urlsafe(48))
                cursor = db.execute(
                    "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'user') RETURNING id",
                    (email, password_hash),
                )
                user = {"id": cursor.fetchone()["id"], "email": email, "password_hash": password_hash}
                db.commit()
            except INTEGRITY_ERRORS:
                db.rollback()
                user = db.execute(
                    "SELECT id, email, password_hash FROM users WHERE LOWER(email) = LOWER(?)", (email,)
                ).fetchone()
                if user is None:
                    current_app.logger.exception("Google account creation conflicted but no account was found")
                    flash("Account sign-in could not be completed. Please try again.", "error")
                    return redirect(url_for("login"))

        session.clear()
        session["user_id"] = user["id"]
        session["password_token"] = make_password_token(user["password_hash"])
        session.permanent = True
        return redirect(url_for("dashboard"))

    @app.route("/setup", methods=["GET", "POST"])
    def setup():
        if has_users():
            return redirect(url_for("login"))

        if request.method == "POST":
            if not validate_csrf():
                abort(400)
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            confirmation = request.form.get("password_confirmation", "")

            if not valid_email(email):
                flash("Enter a valid email address.", "error")
            elif len(password) < 12:
                flash("Password must be at least 12 characters.", "error")
            elif password != confirmation:
                flash("The passwords do not match.", "error")
            else:
                db = get_db()
                password_hash = generate_password_hash(password)
                cursor = db.execute(
                    "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'admin') RETURNING id",
                    (email, password_hash),
                )
                user_id = cursor.fetchone()["id"]
                record_admin_activity("Administrator account created", email, commit=False,
                                      actor={"email": email, "role": "admin"})
                db.commit()
                session.clear()
                session["user_id"] = user_id
                session["password_token"] = make_password_token(password_hash)
                flash("Administrator account created successfully.", "success")
                return redirect(url_for("dashboard"))

        return render_template("setup.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if not has_users():
            return redirect(url_for("setup"))
        if get_current_user() is not None:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            if not validate_csrf():
                abort(400)
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            user = get_db().execute(
                "SELECT id, email, password_hash, role FROM users WHERE LOWER(email) = LOWER(?)",
                (email,),
            ).fetchone()

            if user is None or not check_password_hash(user["password_hash"], password):
                flash("The email address or password is incorrect.", "error")
            else:
                session.clear()
                session["user_id"] = user["id"]
                session["password_token"] = make_password_token(user["password_hash"])
                if user["role"] == "admin":
                    record_admin_activity("Administrator signed in", user["email"], actor=user)
                session.permanent = "remember" in request.form
                return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if not has_users():
            return redirect(url_for("setup"))
        if get_current_user() is not None:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            if not validate_csrf():
                abort(400)
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            confirmation = request.form.get("password_confirmation", "")

            if not valid_email(email):
                flash("Enter a valid email address.", "error")
            elif len(password) < 12:
                flash("Password must be at least 12 characters.", "error")
            elif password != confirmation:
                flash("The passwords do not match.", "error")
            else:
                try:
                    db = get_db()
                    password_hash = generate_password_hash(password)
                    cursor = db.execute(
                        "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'user') RETURNING id",
                        (email, password_hash),
                    )
                    user_id = cursor.fetchone()["id"]
                    db.commit()
                except INTEGRITY_ERRORS:
                    get_db().rollback()
                    flash("An account with this email address already exists.", "error")
                else:
                    session.clear()
                    session["user_id"] = user_id
                    session["password_token"] = make_password_token(password_hash)
                    flash("Account created successfully.", "success")
                    return redirect(url_for("dashboard"))

        return render_template("register.html")

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        if request.method == "POST":
            if not validate_csrf():
                abort(400)
            email = request.form.get("email", "").strip().lower()
            if not valid_email(email):
                flash("Enter the email address for your CyberShield account.", "error")
            elif not brevo_is_configured():
                flash("Email delivery is not configured yet. Ask the administrator to configure email delivery in Render.", "error")
            else:
                account = get_db().execute(
                    "SELECT id, email FROM users WHERE LOWER(email) = LOWER(?)", (email,)
                ).fetchone()
                if account is not None:
                    db = get_db()
                    previous = db.execute(
                        "SELECT requested_at FROM password_reset_codes WHERE user_id = ?",
                        (account["id"],),
                    ).fetchone()
                    now = datetime.now(timezone.utc)
                    if previous is None or now - parse_utc_datetime(previous["requested_at"]) >= timedelta(seconds=60):
                        code = f"{secrets.randbelow(1_000_000):06d}"
                        expires_at = now + timedelta(minutes=10)
                        db.execute(
                            "INSERT INTO password_reset_codes "
                            "(user_id, code_hash, expires_at, attempt_count, requested_at) VALUES (?, ?, ?, 0, ?) "
                            "ON CONFLICT (user_id) DO UPDATE SET code_hash = excluded.code_hash, "
                            "expires_at = excluded.expires_at, attempt_count = 0, requested_at = excluded.requested_at",
                            (account["id"], password_reset_code_digest(account["id"], code),
                             expires_at.isoformat(), now.isoformat()),
                        )
                        db.commit()
                        if not send_password_reset_email(account["email"], code):
                            db.execute("DELETE FROM password_reset_codes WHERE user_id = ?", (account["id"],))
                            db.commit()
                flash("If that email belongs to a CyberShield account, a one-time code will be sent. It expires in 10 minutes. Check spam or ask the administrator to verify email delivery if it does not arrive.", "success")
                return redirect(url_for("reset_password"))
        return render_template("forgot_password.html", page_title="Forgot password")

    @app.route("/reset-password", methods=["GET", "POST"])
    def reset_password():
        if request.method == "POST":
            if not validate_csrf():
                abort(400)
            email = request.form.get("email", "").strip().lower()
            code = request.form.get("code", "").strip()
            new_password = request.form.get("new_password", "")
            confirmation = request.form.get("password_confirmation", "")

            if not valid_email(email):
                flash("Enter the email address for your CyberShield account.", "error")
            elif not code.isascii() or not code.isdecimal() or len(code) != 6:
                flash("Enter the 6-digit code from your email.", "error")
            elif len(new_password) < 12:
                flash("New password must be at least 12 characters.", "error")
            elif new_password != confirmation:
                flash("The passwords do not match.", "error")
            else:
                db = get_db()
                account = db.execute(
                    "SELECT users.id, password_reset_codes.code_hash, password_reset_codes.expires_at, "
                    "password_reset_codes.attempt_count FROM users "
                    "JOIN password_reset_codes ON password_reset_codes.user_id = users.id "
                    "WHERE LOWER(users.email) = LOWER(?)",
                    (email,),
                ).fetchone()
                if account is None:
                    flash("The code is invalid or expired. Request a new code and try again.", "error")
                elif account["attempt_count"] >= 5:
                    db.execute("DELETE FROM password_reset_codes WHERE user_id = ?", (account["id"],))
                    db.commit()
                    flash("Too many incorrect code attempts. Request a new code.", "error")
                elif datetime.now(timezone.utc) >= parse_utc_datetime(account["expires_at"]):
                    db.execute("DELETE FROM password_reset_codes WHERE user_id = ?", (account["id"],))
                    db.commit()
                    flash("The code has expired. Request a new one.", "error")
                elif not hmac.compare_digest(
                    account["code_hash"], password_reset_code_digest(account["id"], code)
                ):
                    db.execute(
                        "UPDATE password_reset_codes SET attempt_count = attempt_count + 1 WHERE user_id = ?",
                        (account["id"],),
                    )
                    db.commit()
                    flash("The code is invalid or expired. Request a new code and try again.", "error")
                else:
                    password_hash = generate_password_hash(new_password)
                    db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, account["id"]))
                    db.execute("DELETE FROM password_reset_codes WHERE user_id = ?", (account["id"],))
                    db.commit()
                    flash("Password reset successfully. Sign in with your new password.", "success")
                    return redirect(url_for("login"))
        return render_template("reset_password.html", page_title="Reset password")

    @app.post("/logout")
    def logout():
        if not validate_csrf():
            abort(400)
        user = get_current_user()
        if user and user["role"] == "admin":
            record_admin_activity("Administrator signed out", user["email"])
        session.clear()
        return redirect(url_for("login"))

    @app.route("/account/password", methods=["GET", "POST"])
    @login_required
    def change_password():
        user = get_current_user()

        if request.method == "POST":
            if not validate_csrf():
                abort(400)

            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            confirmation = request.form.get("password_confirmation", "")
            account = get_db().execute(
                "SELECT password_hash FROM users WHERE id = ?", (user["id"],)
            ).fetchone()

            if account is None or not check_password_hash(account["password_hash"], current_password):
                flash("Your current password is incorrect.", "error")
            elif len(new_password) < 12:
                flash("New password must be at least 12 characters.", "error")
            elif new_password != confirmation:
                flash("The new passwords do not match.", "error")
            elif new_password == current_password:
                flash("Choose a new password different from your current one.", "error")
            else:
                db = get_db()
                new_hash = generate_password_hash(new_password)
                db.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (new_hash, user["id"]),
                )
                record_admin_activity("Changed administrator password", user["email"],
                                      "Password value was not recorded.", commit=False)
                db.commit()
                was_permanent = session.permanent
                session.clear()
                session["user_id"] = user["id"]
                session["password_token"] = make_password_token(new_hash)
                session.permanent = was_permanent
                flash("Password changed successfully.", "success")
                return redirect(url_for("change_password"))

        return render_template("change_password.html", page_title="Change password")

    @app.get("/dashboard")
    @login_required
    def dashboard():
        user = get_current_user()
        if user["role"] == "admin":
            return redirect(url_for("admin_dashboard"))

        db = get_db()
        user_id = user["id"]
        scan_count = db.execute(
            "SELECT COUNT(*) AS count FROM scans WHERE user_id = ? AND user_hidden_at IS NULL", (user_id,)
        ).fetchone()["count"]
        alert_count = db.execute(
            "SELECT COUNT(*) AS count FROM scans WHERE user_id = ? AND user_hidden_at IS NULL "
            "AND lower(risk) IN ('high', 'critical')",
            (user_id,),
        ).fetchone()["count"]
        recent_scans = db.execute(
            "SELECT id, module, target, risk, created_at FROM scans "
            "WHERE user_id = ? AND user_hidden_at IS NULL ORDER BY id DESC LIMIT 5",
            (user_id,),
        ).fetchall()
        return render_template(
            "user_dashboard.html",
            page_title="My dashboard",
            scan_count=scan_count,
            alert_count=alert_count,
            recent_scans=recent_scans,
            dashboard_data=dashboard_analytics(db, user_id=user_id),
        )

    @app.get("/admin")
    @admin_required
    def admin_dashboard():
        db = get_db()
        user_count = db.execute("SELECT COUNT(*) AS count FROM users WHERE role = 'user'").fetchone()["count"]
        scan_count = db.execute("SELECT COUNT(*) AS count FROM scans").fetchone()["count"]
        alert_count = db.execute(
            "SELECT COUNT(*) AS count FROM scans WHERE lower(risk) IN ('high', 'critical')"
        ).fetchone()["count"]
        recent_scans = db.execute(
            "SELECT scans.id, scans.module, scans.target, scans.risk, scans.created_at, users.email "
            "FROM scans JOIN users ON users.id = scans.user_id ORDER BY scans.id DESC LIMIT 8"
        ).fetchall()
        return render_template(
            "admin_dashboard.html",
            page_title="Admin overview",
            user_count=user_count,
            scan_count=scan_count,
            alert_count=alert_count,
            recent_scans=recent_scans,
            dashboard_data=dashboard_analytics(db),
        )

    @app.get("/admin/activity")
    @admin_required
    def admin_activity():
        events = get_db().execute(
            "SELECT actor_email, action, target, details, created_at "
            "FROM admin_activity ORDER BY id DESC LIMIT 200"
        ).fetchall()
        return render_template(
            "admin_activity.html",
            page_title="Admin Activity Log",
            events=events,
        )

    @app.route("/account/agents", methods=["GET", "POST"])
    @login_required
    def manage_agents():
        user = get_current_user()
        db = get_db()
        new_agent_token = None
        if request.method == "POST":
            if not validate_csrf():
                abort(400)
            action = request.form.get("action", "create")
            if action != "create":
                abort(400)
            name = request.form.get("name", "").strip()
            platform = request.form.get("platform", "windows").strip().lower()
            if platform not in ("windows", "linux", "macos"):
                flash("Select Windows, Linux, or macOS.", "error")
            elif not name or len(name) > 80:
                flash("Enter a device name up to 80 characters long.", "error")
            else:
                active_count = db.execute(
                    "SELECT COUNT(*) AS count FROM endpoint_agents WHERE user_id = ? AND revoked_at IS NULL",
                    (user["id"],),
                ).fetchone()["count"]
                if active_count >= 10:
                    flash("Maximum 10 active agents per account. Revoke one before adding another.", "error")
                else:
                    new_agent_token = secrets.token_urlsafe(32)
                    token_hash = hashlib.sha256(new_agent_token.encode("utf-8")).hexdigest()
                    db.execute(
                        "INSERT INTO endpoint_agents (user_id, name, platform, token_hash) VALUES (?, ?, ?, ?)",
                        (user["id"], name, platform, token_hash),
                    )
                    db.commit()
        agents = db.execute(
            "SELECT agents.id, agents.name, agents.platform, agents.created_at, agents.last_seen_at, agents.agent_version, "
            "agents.warning_channels, agents.revoked_at, "
            "(SELECT MAX(events.event_time) FROM endpoint_events AS events WHERE events.agent_id = agents.id) AS last_event_at "
            "FROM endpoint_agents AS agents WHERE agents.user_id = ? ORDER BY agents.id DESC",
            (user["id"],),
        ).fetchall()
        agents = [dict(agent) | {"online": _agent_is_online(agent["last_seen_at"])} for agent in agents]
        selected_platform = request.form.get("platform", "windows") if request.method == "POST" else request.args.get("platform", "windows")
        if selected_platform not in ("windows", "linux", "macos"):
            selected_platform = "windows"
        return render_template(
            "endpoint_agents.html",
            page_title="Agents",
            agents=agents,
            new_agent_token=new_agent_token,
            selected_platform=selected_platform,
            agent_versions=_agent_release_versions(),
        )

    @app.get("/account/windows-dashboard")
    @login_required
    def legacy_windows_dashboard():
        return redirect(url_for("agent_dashboard"), code=301)

    @app.get("/account/agent-dashboard")
    @login_required
    def agent_dashboard():
        return render_template("windows_dashboard.html", page_title="Agent dashboard")

    @app.get("/account/edr-xdr")
    @login_required
    def edr_xdr_dashboard():
        """Manage exact-host website policies and report their device status."""
        user = get_current_user()
        db = get_db()
        agent_conditions = ["agents.revoked_at IS NULL"]
        agent_parameters = []
        if user["role"] != "admin":
            agent_conditions.append("agents.user_id = ?")
            agent_parameters.append(user["id"])

        agents = [dict(row) for row in db.execute(
            "SELECT agents.id, agents.user_id, agents.name, agents.platform, agents.last_seen_at, "
            "agents.agent_version, agents.policy_revision, "
            "agents.policy_status, agents.policy_error, agents.policy_applied_at "
            "FROM endpoint_agents AS agents "
            "WHERE " + " AND ".join(agent_conditions) + " ORDER BY agents.name",
            tuple(agent_parameters),
        ).fetchall()]
        for agent in agents:
            agent["online"] = _agent_is_online(agent["last_seen_at"])
            desired_policy = _effective_domain_policy(db, agent["id"])
            warning_minimums = {"windows": "1.8.0", "linux": "1.7.2"}
            if desired_policy["warning_domains"] and agent["platform"] not in warning_minimums:
                agent["policy_delivery"] = "Warning unsupported on this platform"
            elif (desired_policy["warning_domains"] and agent["platform"] in warning_minimums
                    and not _agent_version_at_least(agent["agent_version"], warning_minimums[agent["platform"]])):
                label = "Windows" if agent["platform"] == "windows" else "Linux"
                agent["policy_delivery"] = f"Upgrade required · install {label} agent {warning_minimums[agent['platform']]} or later"
            elif agent["policy_status"] == "applied" and agent["policy_revision"] == desired_policy["revision"]:
                agent["policy_delivery"] = "Applied · warning interstitial" if desired_policy["warning_domains"] else "Applied"
            elif agent["policy_status"] == "error" and agent["policy_revision"] == desired_policy["revision"]:
                agent["policy_delivery"] = "Error"
            elif not desired_policy["domain_actions"] and not agent["policy_revision"]:
                agent["policy_delivery"] = "No policy"
            else:
                agent["policy_delivery"] = "Pending"
            if agent["user_id"] != user["id"]:
                agent["policy_delivery"] = "Managed by device owner"
        platform_counts = {
            platform: {
                "devices": sum(agent["platform"] == platform for agent in agents),
                "online": sum(agent["platform"] == platform and agent["online"] for agent in agents),
            }
            for platform in ("windows", "linux", "macos")
        }

        policies = [dict(row) for row in db.execute(
            "SELECT policies.id, policies.name, policies.agent_id, policies.domains_json, policies.action, policies.created_at, "
            "agents.name AS agent_name FROM endpoint_domain_policies AS policies "
            "JOIN endpoint_agents AS agents ON agents.id = policies.agent_id "
            "WHERE policies.user_id = ? ORDER BY policies.id DESC",
            (user["id"],),
        ).fetchall()]
        for policy in policies:
            try:
                policy["domains"] = json.loads(policy["domains_json"])
            except (TypeError, json.JSONDecodeError):
                policy["domains"] = []
        return render_template(
            "edr_xdr_dashboard.html",
            page_title="Web Filtering",
            agents=agents,
            platform_counts=platform_counts,
            device_options=[agent for agent in agents if agent["user_id"] == user["id"]],
            policies=policies,
        )

    @app.post("/account/edr-xdr/policies")
    @login_required
    def create_endpoint_domain_policy():
        if not validate_csrf():
            abort(400)
        user = get_current_user()
        name = request.form.get("name", "").strip()
        action = request.form.get("action", "block").strip().lower()
        try:
            agent_id = int(request.form.get("agent_id", ""))
        except ValueError:
            agent_id = None
        if not name or len(name) > 80:
            flash("Enter a policy name up to 80 characters long.", "error")
        elif action not in {"allow", "warning", "block"}:
            flash("Choose Allow, Warning, or Block for this policy.", "error")
        elif agent_id is None:
            flash("Choose a device for this policy.", "error")
        else:
            try:
                domains = _normalize_policy_domains(request.form.get("domains", ""))
            except ValueError as error:
                flash(str(error), "error")
            else:
                db = get_db()
                agent = db.execute(
                    "SELECT id, platform FROM endpoint_agents WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
                    (agent_id, user["id"]),
                ).fetchone()
                if agent is None:
                    abort(404)
                if action == "warning" and agent["platform"] == "macos":
                    flash("Warning interstitials are supported by Windows and Linux agents. macOS warning policies are not created.", "error")
                    return redirect(url_for("edr_xdr_dashboard"))
                policy_count = db.execute(
                    "SELECT COUNT(*) AS count FROM endpoint_domain_policies WHERE agent_id = ? AND active = TRUE",
                    (agent_id,),
                ).fetchone()["count"]
                if policy_count >= 10:
                    flash("A device can have at most 10 active domain policies.", "error")
                    return redirect(url_for("edr_xdr_dashboard"))
                db.execute(
                    "INSERT INTO endpoint_domain_policies (user_id, agent_id, name, domains_json, action) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (user["id"], agent_id, name, json.dumps(domains, separators=(",", ":")), action),
                )
                db.commit()
                if action == "warning":
                    minimum = "1.8.0" if agent["platform"] == "windows" else "1.7.2"
                    platform_label = "Windows" if agent["platform"] == "windows" else "Linux"
                    flash(
                        f"Warning policy created. Install {platform_label} agent {minimum} or later on the device; it will show a CyberShield warning page with a temporary 10-minute continue option.",
                        "success",
                    )
                else:
                    flash(
                        f"Domain {action} policy created. The selected device will update its managed hosts entries on its next check-in.",
                        "success",
                    )
        return redirect(url_for("edr_xdr_dashboard"))

    @app.post("/account/edr-xdr/policies/<int:policy_id>/delete")
    @login_required
    def delete_endpoint_domain_policy(policy_id):
        if not validate_csrf():
            abort(400)
        user = get_current_user()
        db = get_db()
        result = db.execute(
            "DELETE FROM endpoint_domain_policies WHERE id = ? AND user_id = ?",
            (policy_id, user["id"]),
        )
        if not result.rowcount:
            abort(404)
        db.commit()
        flash("Policy removed. Assigned online agents will remove its block entries at their next check-in.", "success")
        return redirect(url_for("edr_xdr_dashboard"))

    @app.post("/account/agents/<int:agent_id>/revoke")
    @login_required
    def revoke_agent(agent_id):
        if not validate_csrf():
            abort(400)
        user = get_current_user()
        db = get_db()
        db.execute(
            "UPDATE endpoint_agents SET revoked_at = CURRENT_TIMESTAMP "
            "WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
            (agent_id, user["id"]),
        )
        db.commit()
        flash("Agent access revoked. Stop or remove the agent on that device too.", "success")
        return redirect(url_for("manage_agents"))

    @app.post("/account/agents/<int:agent_id>/delete")
    @login_required
    def delete_agent(agent_id):
        if not validate_csrf():
            abort(400)
        user = get_current_user()
        db = get_db()
        result = db.execute(
            "DELETE FROM endpoint_agents WHERE id = ? AND user_id = ? AND revoked_at IS NOT NULL",
            (agent_id, user["id"]),
        )
        if result.rowcount:
            db.commit()
            flash("Revoked device and its saved event history were permanently deleted.", "success")
        else:
            flash("Only a revoked device belonging to your account can be deleted.", "error")
        return redirect(url_for("manage_agents"))

    @app.get("/account/agents/windows-agent.ps1")
    @login_required
    def download_windows_agent():
        agent_path = Path(app.root_path) / "agent" / "windows_agent.ps1"
        response = send_file(agent_path, as_attachment=True, download_name="cybershield-windows-agent.ps1", mimetype="text/plain", max_age=0)
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        return response

    @app.get("/account/agents/linux-agent.py")
    @login_required
    def download_linux_agent():
        agent_path = Path(app.root_path) / "agent" / "linux_agent.py"
        response = send_file(
            agent_path,
            as_attachment=True,
            download_name="cybershield-linux-agent.py",
            mimetype="text/x-python",
            max_age=0,
        )
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        return response

    @app.get("/account/agents/macos-agent.py")
    @login_required
    def download_macos_agent():
        agent_path = Path(app.root_path) / "agent" / "macos_agent.py"
        response = send_file(agent_path, as_attachment=True, download_name="cybershield-macos-agent.py", mimetype="text/x-python", max_age=0)
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        return response

    @app.get("/account/agents/report.pdf")
    @login_required
    def download_agent_event_report():
        user = get_current_user()
        db = get_db()
        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        cutoff_parameter = cutoff if current_app.config.get("DATABASE_URL") else cutoff.strftime("%Y-%m-%d %H:%M:%S")
        where = "events.created_at >= ?"
        parameters = [cutoff_parameter]
        if user["role"] != "admin":
            where += " AND agents.user_id = ?"
            parameters.append(user["id"])
        total_count = db.execute(
            "SELECT COUNT(*) AS count FROM endpoint_events AS events "
            "JOIN endpoint_agents AS agents ON agents.id = events.agent_id WHERE " + where,
            tuple(parameters),
        ).fetchone()["count"]
        rows = db.execute(
            "SELECT events.source_ref, events.channel, events.event_time, events.event_id, events.event_name, "
            "events.source_ip, events.source_port, events.destination_ip, events.destination_port, "
            "events.network_protocol, events.network_direction, events.alert_level, events.alert_text, "
            "agents.name AS agent_name, agents.platform AS agent_platform, users.email AS account_email "
            "FROM endpoint_events AS events JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
            "JOIN users ON users.id = agents.user_id WHERE " + where +
            " ORDER BY events.created_at DESC, events.id DESC LIMIT 2001",
            tuple(parameters),
        ).fetchall()
        report_events = []
        for row in rows[:2000]:
            event_time = parse_utc_datetime(row["event_time"])
            item = {
                "source_ref": row["source_ref"],
                "channel": row["channel"],
                "record_id": str(row["source_ref"]).rsplit(":", 1)[-1],
                "event_time_ist": event_time.astimezone(INDIA_TIMEZONE).strftime("%Y-%m-%d %H:%M:%S IST"),
                "event_id": row["event_id"],
                "event_name": row["event_name"],
                "source_ip": row["source_ip"],
                "source_port": row["source_port"],
                "destination_ip": row["destination_ip"],
                "destination_port": row["destination_port"],
                "network_protocol": row["network_protocol"],
                "network_direction": row["network_direction"],
                "alert_level": row["alert_level"],
                "alert_text": row["alert_text"],
                "mitre_attack": mitre_attack_mappings(
                    row["agent_platform"], row["event_id"], row["event_name"], row["alert_text"]
                ),
                "agent_name": row["agent_name"],
                "platform": {"windows": "Windows", "linux": "Linux", "macos": "macOS"}.get(row["agent_platform"], "Unknown"),
            }
            if user["role"] == "admin":
                item["account_email"] = row["account_email"]
            report_events.append(item)
        generated_at = datetime.now(INDIA_TIMEZONE).strftime("%Y-%m-%d %H:%M:%S IST")
        report = build_agent_events_pdf(
            report_events, generated_at, "Previous 24 hours", total_count,
            admin_view=user["role"] == "admin",
        )
        filename = f"cybershield-agent-events-{datetime.now(INDIA_TIMEZONE):%Y%m%d-%H%M%S}.pdf"
        return send_file(report, mimetype="application/pdf", as_attachment=True, download_name=filename)

    @app.get("/api/agent/dashboard")
    @login_required
    def agent_dashboard_data():
        user = get_current_user()
        db = get_db()
        query = request.args.get("q", "").strip()
        time_range = request.args.get("range", "24h")
        platform = request.args.get("platform", "all").strip().lower()
        if platform not in ("all", "windows", "linux", "macos"):
            return jsonify({"error": "Choose all platforms, Windows, Linux, or macOS."}), 400
        range_sql = {
            "1h": ("events.event_time >= NOW() - INTERVAL '1 hour'", "datetime(events.event_time) >= datetime('now', '-1 hour')"),
            "24h": ("events.event_time >= NOW() - INTERVAL '24 hours'", "datetime(events.event_time) >= datetime('now', '-24 hours')"),
            "7d": ("events.event_time >= NOW() - INTERVAL '7 days'", "datetime(events.event_time) >= datetime('now', '-7 days')"),
            "all": ("", ""),
        }
        if time_range not in range_sql:
            return jsonify({"error": "Choose 1 hour, 24 hours, 7 days, or all available events."}), 400
        range_clause = range_sql[time_range][0 if current_app.config.get("DATABASE_URL") else 1]
        range_clause = f" AND ({range_clause})" if range_clause else ""
        record_id_expression = (
            "split_part(events.source_ref, ':', 2)"
            if current_app.config.get("DATABASE_URL")
            else "substr(events.source_ref, instr(events.source_ref, ':') + 1)"
        )
        try:
            spl = _agent_spl_query(
                query, user["role"] == "admin", record_id_expression
            )
        except ValueError as error:
            return jsonify({"error": str(error)}), 400
        filter_clause = f" AND ({spl['filter_sql']})" if spl["filter_sql"] else ""
        row_parameters = list(spl["filter_parameters"])
        if platform != "all":
            filter_clause += " AND agents.platform = ?"
            row_parameters.append(platform)
        default_event_feed = not spl["filter_sql"] and spl["sort_column"] == "events.id" and spl["sort_direction"] == "DESC"
        sort_clause = f" ORDER BY {spl['sort_column']} {spl['sort_direction']}, events.id DESC LIMIT {spl['limit']}"
        def fetch_event_rows(select_fields, source_sql, parameters):
            filtered_source = source_sql + range_clause + filter_clause
            if default_event_feed:
                # Balance the default feed by device, channel, and event ID.
                # Frequent 4624 sign-ins (or 5156 allowed connections) must not
                # crowd less frequent supported event types out of the table.
                # Keep each event type's newest alert and Windows login result
                # at the front so high-volume feeds still show important rows
                # without requiring a display-filter search.
                ranked_sql = (
                    "WITH ranked AS (SELECT " + select_fields + ", "
                    + "ROW_NUMBER() OVER (PARTITION BY events.agent_id, events.channel, events.event_id "
                    + "ORDER BY events.id DESC) AS event_type_rank " + filtered_source + ") "
                    + f"SELECT * FROM ranked ORDER BY CASE WHEN event_type_rank = 1 AND "
                    + "(alert_level IS NOT NULL OR (agent_platform = 'windows' AND event_id IN (4624, 4625))) "
                    + "THEN 0 ELSE 1 END ASC, event_type_rank ASC, id DESC "
                    + f"LIMIT {spl['limit']}"
                )
                return db.execute(ranked_sql, parameters).fetchall()
            return db.execute(
                "SELECT " + select_fields + filtered_source + sort_clause,
                parameters,
            ).fetchall()
        if user["role"] == "admin":
            agents = db.execute(
                "SELECT id, last_seen_at FROM endpoint_agents WHERE revoked_at IS NULL"
            ).fetchall()
            if spl["stats_by"]:
                stats_label, stats_expression = spl["stats_by"]
                rows = db.execute(
                    f"SELECT {stats_expression} AS group_value, COUNT(*) AS count "
                    "FROM endpoint_events AS events JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
                    "JOIN users ON users.id = agents.user_id WHERE agents.revoked_at IS NULL "
                    + range_clause + filter_clause + f" GROUP BY {stats_expression} ORDER BY count DESC LIMIT {spl['limit']}",
                    tuple(row_parameters),
                ).fetchall()
            else:
                rows = fetch_event_rows(
                    "events.id, events.agent_id, events.source_ref, events.channel, events.event_time, events.event_id, events.event_name, events.source_ip, events.source_port, "
                    "events.destination_ip, events.destination_port, events.network_protocol, events.network_direction, "
                    "events.alert_level, events.alert_text, agents.name AS agent_name, agents.platform AS agent_platform, users.email AS account_email ",
                    "FROM endpoint_events AS events JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
                    "JOIN users ON users.id = agents.user_id WHERE agents.revoked_at IS NULL ",
                    tuple(row_parameters),
                )
            if current_app.config.get("DATABASE_URL"):
                alert_count = db.execute(
                    "SELECT COUNT(*) AS count FROM endpoint_events AS events "
                    "JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
                    "WHERE agents.revoked_at IS NULL AND events.alert_level IS NOT NULL "
                    "AND events.created_at >= NOW() - INTERVAL '24 hours'"
                ).fetchone()["count"]
            else:
                alert_count = db.execute(
                    "SELECT COUNT(*) AS count FROM endpoint_events AS events "
                    "JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
                    "WHERE agents.revoked_at IS NULL AND events.alert_level IS NOT NULL "
                    "AND datetime(events.created_at) >= datetime('now', '-1 day')"
                ).fetchone()["count"]
        else:
            agents = db.execute(
                "SELECT id, last_seen_at FROM endpoint_agents WHERE user_id = ? AND revoked_at IS NULL",
                (user["id"],),
            ).fetchall()
            if spl["stats_by"]:
                stats_label, stats_expression = spl["stats_by"]
                rows = db.execute(
                    f"SELECT {stats_expression} AS group_value, COUNT(*) AS count "
                    "FROM endpoint_events AS events JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
                    "WHERE agents.user_id = ? AND agents.revoked_at IS NULL "
                    + range_clause + filter_clause + f" GROUP BY {stats_expression} ORDER BY count DESC LIMIT {spl['limit']}",
                    (user["id"], *row_parameters),
                ).fetchall()
            else:
                rows = fetch_event_rows(
                    "events.id, events.agent_id, events.source_ref, events.channel, events.event_time, events.event_id, events.event_name, events.source_ip, events.source_port, "
                    "events.destination_ip, events.destination_port, events.network_protocol, events.network_direction, "
                    "events.alert_level, events.alert_text, agents.name AS agent_name, agents.platform AS agent_platform ",
                    "FROM endpoint_events AS events JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
                    "WHERE agents.user_id = ? AND agents.revoked_at IS NULL ",
                    (user["id"], *row_parameters),
                )
            if current_app.config.get("DATABASE_URL"):
                alert_count = db.execute(
                    "SELECT COUNT(*) AS count FROM endpoint_events AS events "
                    "JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
                    "WHERE agents.user_id = ? AND agents.revoked_at IS NULL "
                    "AND events.alert_level IS NOT NULL AND events.created_at >= NOW() - INTERVAL '24 hours'",
                    (user["id"],),
                ).fetchone()["count"]
            else:
                alert_count = db.execute(
                    "SELECT COUNT(*) AS count FROM endpoint_events AS events "
                    "JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
                    "WHERE agents.user_id = ? AND agents.revoked_at IS NULL "
                    "AND events.alert_level IS NOT NULL AND datetime(events.created_at) >= datetime('now', '-1 day')",
                    (user["id"],),
                ).fetchone()["count"]

        now = datetime.now(timezone.utc)
        recent = []
        for row in ([] if spl["stats_by"] else rows):
            network_context = None
            auth_source_port = row["source_port"]
            if (
                row["agent_platform"] == "windows"
                and row["event_id"] in (4624, 4625, 4768, 4769, 4771)
                and row["source_ip"]
                and auth_source_port not in (None, 0)
            ):
                try:
                    auth_time = row["event_time"]
                    if not isinstance(auth_time, datetime):
                        auth_time = datetime.fromisoformat(str(auth_time).replace("Z", "+00:00"))
                    if auth_time.tzinfo is None:
                        auth_time = auth_time.replace(tzinfo=timezone.utc)
                    lower_time = auth_time - timedelta(seconds=30)
                    upper_time = auth_time + timedelta(seconds=30)
                    if current_app.config.get("DATABASE_URL"):
                        time_match = "events.event_time BETWEEN ? AND ?"
                        time_parameters = (lower_time, upper_time)
                    else:
                        time_match = "datetime(events.event_time) BETWEEN datetime(?) AND datetime(?)"
                        time_parameters = (lower_time.isoformat(), upper_time.isoformat())
                    candidates = db.execute(
                        "SELECT events.event_id, events.event_time, events.event_name, events.source_ref, "
                        "events.destination_ip, events.destination_port, events.network_protocol, events.network_direction "
                        "FROM endpoint_events AS events WHERE events.agent_id = ? AND events.channel = 'Security' "
                        "AND events.event_id IN (5152, 5153, 5156, 5157) AND events.source_ip = ? "
                        "AND events.source_port = ? AND " + time_match,
                        (row["agent_id"], row["source_ip"], auth_source_port, *time_parameters),
                    ).fetchall()
                    if candidates:
                        matched = min(
                            candidates,
                            key=lambda candidate: abs(
                                (candidate["event_time"] if isinstance(candidate["event_time"], datetime)
                                 else datetime.fromisoformat(str(candidate["event_time"]).replace("Z", "+00:00")))
                                .replace(tzinfo=timezone.utc)
                                .timestamp() - auth_time.timestamp()
                            ),
                        )
                        network_context = {
                            "event_id": matched["event_id"],
                            "event_name": matched["event_name"],
                            "record_id": str(matched["source_ref"]).rsplit(":", 1)[-1],
                            "destination_ip": matched["destination_ip"],
                            "destination_port": matched["destination_port"],
                            "network_protocol": matched["network_protocol"],
                            "network_direction": matched["network_direction"],
                            "basis": "Same device, source IP and source port; within 30 seconds.",
                        }
                except (TypeError, ValueError, OverflowError):
                    network_context = None
            item = {
                "event_time": str(row["event_time"]),
                "event_id": row["event_id"],
                "log_source": row["channel"],
                "record_id": str(row["source_ref"]).rsplit(":", 1)[-1],
                "event_name": row["event_name"],
                "source_ip": row["source_ip"] or "Not present",
                "source_port": row["source_port"],
                "destination_ip": row["destination_ip"] or "Not present",
                "destination_port": row["destination_port"],
                "network_protocol": row["network_protocol"] or "",
                "network_direction": row["network_direction"] or "",
                "network_context": network_context,
                "alert_level": row["alert_level"] or "Info",
                "alert_text": row["alert_text"] or row["event_name"],
                "mitre_attack": mitre_attack_mappings(
                    row["agent_platform"], row["event_id"], row["event_name"], row["alert_text"]
                ),
                "agent_name": row["agent_name"],
                "platform": {"windows": "Windows", "linux": "Linux", "macos": "macOS"}.get(row["agent_platform"], "Unknown"),
            }
            if user["role"] == "admin":
                item["account_email"] = row["account_email"]
            recent.append(item)
        stats_rows = [
            {"group_value": row["group_value"] if row["group_value"] is not None else "Not present", "count": row["count"]}
            for row in rows
        ] if spl["stats_by"] else None
        latest_alert_age_clause = (
            "events.created_at >= NOW() - INTERVAL '24 hours'"
            if current_app.config.get("DATABASE_URL")
            else "datetime(events.created_at) >= datetime('now', '-1 day')"
        )
        latest_alert_scope = " AND agents.user_id = ?" if user["role"] != "admin" else ""
        latest_alert_parameters = (user["id"],) if user["role"] != "admin" else ()
        latest_alert_row = db.execute(
            "SELECT events.id, events.event_id, events.event_name, events.alert_level, events.alert_text, "
            "events.event_time, events.source_ip, agents.name AS agent_name, agents.platform AS agent_platform "
            "FROM endpoint_events AS events JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
            "WHERE agents.revoked_at IS NULL AND events.alert_level IS NOT NULL AND "
            + latest_alert_age_clause + latest_alert_scope
            + " ORDER BY events.created_at DESC, events.id DESC LIMIT 1",
            latest_alert_parameters,
        ).fetchone()
        latest_alert = None
        if latest_alert_row:
            latest_alert = {
                "id": latest_alert_row["id"],
                "event_id": latest_alert_row["event_id"],
                "event_name": latest_alert_row["event_name"],
                "alert_level": latest_alert_row["alert_level"],
                "alert_text": latest_alert_row["alert_text"],
                "event_time": str(latest_alert_row["event_time"]),
                "source_ip": latest_alert_row["source_ip"] or "Not present",
                "agent_name": latest_alert_row["agent_name"],
                "mitre_attack": mitre_attack_mappings(
                    latest_alert_row["agent_platform"], latest_alert_row["event_id"],
                    latest_alert_row["event_name"], latest_alert_row["alert_text"],
                ),
            }
        device_scope = ["agents.revoked_at IS NULL"]
        device_parameters = []
        if user["role"] != "admin":
            device_scope.append("agents.user_id = ?")
            device_parameters.append(user["id"])
        if platform != "all":
            device_scope.append("agents.platform = ?")
            device_parameters.append(platform)
        device_rows = db.execute(
            "SELECT agents.id, agents.name, agents.platform, agents.last_seen_at, "
            "agents.warning_channels, agents.agent_version, "
            "(SELECT MAX(events.event_time) FROM endpoint_events AS events "
            "WHERE events.agent_id = agents.id) AS last_event_at, "
            "(SELECT MAX(events.created_at) FROM endpoint_events AS events "
            "WHERE events.agent_id = agents.id) AS last_event_received_at "
            "FROM endpoint_agents AS agents WHERE " + " AND ".join(device_scope)
            + " ORDER BY agents.name, agents.id",
            tuple(device_parameters),
        ).fetchall()
        source_received_clause = (
            "events.created_at >= NOW() - INTERVAL '24 hours'"
            if current_app.config.get("DATABASE_URL")
            else "datetime(events.created_at) >= datetime('now', '-1 day')"
        )
        source_rows = db.execute(
            "SELECT events.agent_id, events.channel, COUNT(*) AS event_count, "
            "MAX(events.created_at) AS last_received_at "
            "FROM endpoint_events AS events JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
            "WHERE " + " AND ".join(device_scope) + " AND " + source_received_clause + " "
            "GROUP BY events.agent_id, events.channel ORDER BY events.agent_id, event_count DESC, events.channel",
            tuple(device_parameters),
        ).fetchall()
        sources_by_agent = {}
        for source in source_rows:
            sources_by_agent.setdefault(source["agent_id"], []).append({
                "channel": source["channel"],
                "event_count": source["event_count"],
                "last_received_at": str(source["last_received_at"]) if source["last_received_at"] else None,
            })
        devices = []
        for device in device_rows:
            last_event_at = device["last_event_at"]
            last_event_received_at = device["last_event_received_at"]
            freshness_state = "waiting"
            freshness_label = "Waiting for first event"
            if last_event_received_at:
                try:
                    event_age = now - parse_utc_datetime(last_event_received_at)
                    if timedelta(0) <= event_age <= timedelta(minutes=15):
                        freshness_state = "recent"
                        freshness_label = "Recent · within 15 min"
                    elif event_age < timedelta(0):
                        freshness_state = "warning"
                        freshness_label = "Event time is ahead of server clock"
                    else:
                        freshness_state = "stale"
                        freshness_label = "No event in 15+ min"
                except (TypeError, ValueError, OverflowError):
                    freshness_state = "warning"
                    freshness_label = "Event time unavailable"
            online = _agent_is_online(device["last_seen_at"], now)
            reported_warnings = [
                channel for channel in str(device["warning_channels"] or "").split(",") if channel
            ]
            diagnostic_state = "warning"
            if not online:
                if not device["last_seen_at"]:
                    diagnostic = "No accepted check-in yet. Verify the service, network access, and active device token."
                else:
                    try:
                        checkin_age = now - parse_utc_datetime(device["last_seen_at"])
                        minutes = max(2, int(checkin_age.total_seconds() // 60))
                        diagnostic = f"No accepted check-in for about {minutes} min. Check the service, network, and token status under Manage agents."
                    except (TypeError, ValueError, OverflowError):
                        diagnostic = "No recent accepted check-in. Check the service, network, and token status under Manage agents."
            elif reported_warnings:
                diagnostic = "Agent-reported log read warning(s): " + ", ".join(reported_warnings) + ". Check the source and required permissions."
            elif freshness_state == "recent":
                diagnostic_state = "good"
                diagnostic = "Recent event received; check-in and event ingestion are working."
            else:
                diagnostic = "Agent is checking in, but no matching event was received recently. This may be normal while idle; generate a supported event to confirm collection."
            devices.append({
                "name": device["name"],
                "platform": {"windows": "Windows", "linux": "Linux", "macos": "macOS"}.get(device["platform"], "Unknown"),
                "agent_version": device["agent_version"],
                "online": online,
                "last_seen_at": str(device["last_seen_at"]) if device["last_seen_at"] else None,
                "last_event_at": str(last_event_at) if last_event_at else None,
                "event_freshness": freshness_label,
                "event_freshness_state": freshness_state,
                "event_sources": sources_by_agent.get(device["id"], []),
                "diagnostic": diagnostic,
                "diagnostic_state": diagnostic_state,
            })
        return jsonify({
            "connected": len(agents),
            "online": sum(_agent_is_online(agent["last_seen_at"], now) for agent in agents),
            "alerts_24h": alert_count,
            "latest_alert": latest_alert,
            "devices": devices,
            "events": recent,
            "stats": stats_rows,
            "stats_field": spl["stats_by"][0] if spl["stats_by"] else None,
            "display_fields": spl["display_fields"],
            "refresh_seconds": 15,
            "filter_query": query,
            "time_range": time_range,
        })

    @app.post("/api/agent/events")
    def receive_agent_events():
        if request.content_length and request.content_length > 4 * 1024 * 1024:
            return jsonify({"error": "Batch is too large."}), 413
        authorization = request.headers.get("Authorization", "")
        if not authorization.startswith("Bearer "):
            return jsonify({"error": "Agent token required."}), 401
        token = authorization[7:].strip()
        if not token or len(token) > 256:
            return jsonify({"error": "Invalid agent token."}), 401
        db = get_db()
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        agent = db.execute(
            "SELECT id, user_id, last_seen_at, platform FROM endpoint_agents "
            "WHERE token_hash = ? AND revoked_at IS NULL",
            (token_hash,),
        ).fetchone()
        if agent is None:
            return jsonify({"error": "Agent token is invalid or revoked."}), 401
        payload = request.get_json(silent=True)
        events = payload.get("events") if isinstance(payload, dict) else None
        if not isinstance(events, list) or len(events) > 2000:
            return jsonify({"error": "Send an events list containing at most 2000 records."}), 400
        agent_version = payload.get("agent_version", "") if isinstance(payload, dict) else ""
        if not isinstance(agent_version, str) or (agent_version and not re.fullmatch(r"[0-9A-Za-z._+-]{1,32}", agent_version)):
            return jsonify({"error": "Agent version is invalid."}), 400
        warning_channels = payload.get("warning_channels", []) if isinstance(payload, dict) else []
        platform = agent.get("platform", "windows") if hasattr(agent, "get") else agent["platform"]
        warning_allowlist = {
            "windows": {
                "Security", "System", "Defender", "WindowsPowerShell",
                "PowerShellOperational", "Firewall", "RdpLocal", "RdpRemote",
            },
            "linux": {"systemd-journal", "auth-log", "audit-log"},
            "macos": {"unified-log", "openbsm-audit", "local-queue-full"},
        }.get(platform, set())
        if (not isinstance(warning_channels, list) or len(warning_channels) > 8
                or any(value not in warning_allowlist for value in warning_channels)):
            return jsonify({"error": "Agent warning channel list is invalid."}), 400
        warning_channels = sorted(set(warning_channels))

        validated = []
        for item in events:
            if not isinstance(item, dict):
                return jsonify({"error": "Each event must be an object."}), 400
            channel = item.get("channel")
            event_id = item.get("event_id")
            record_id = item.get("record_id")
            if not isinstance(channel, str) or isinstance(event_id, bool) or not isinstance(event_id, int):
                return jsonify({"error": "Event channel or ID is invalid."}), 400
            channel_key = channel.strip().casefold()
            windows_channels = {
                "security": "Security",
                "system": "System",
                "microsoft-windows-windows defender/operational": "Microsoft-Windows-Windows Defender/Operational",
                "windows powershell": "Windows PowerShell",
                "microsoft-windows-powershell/operational": "Microsoft-Windows-PowerShell/Operational",
                "microsoft-windows-windows firewall with advanced security/firewall": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
                "microsoft-windows-terminalservices-localsessionmanager/operational": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                "microsoft-windows-terminalservices-remoteconnectionmanager/operational": "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
            }
            posix_channels = {
                "linux": {
                    "linux/systemd journal": "Linux/systemd journal",
                    "linux/auditd": "Linux/auditd",
                },
                "macos": {
                    "macos/unified log": "macOS/Unified Log",
                    "macos/openbsm audit": "macOS/OpenBSM Audit",
                },
            }
            if platform == "windows":
                canonical_channel = windows_channels.get(channel_key)
                rule = WINDOWS_AGENT_EVENT_RULES.get((channel_key, event_id))
            elif platform == "macos" and channel_key == "macos/openbsm audit" and 0 <= event_id <= 65535:
                canonical_channel = "macOS/OpenBSM Audit"
                supplied_name = item.get("event_name")
                rule = (supplied_name if isinstance(supplied_name, str)
                        and re.fullmatch(r"[A-Za-z0-9_.+-]{1,64}", supplied_name)
                        else f"OpenBSM audit event {event_id}", None, None)
            else:
                canonical_channel = posix_channels.get(platform, {}).get(channel_key)
                rule = POSIX_AGENT_EVENT_RULES.get(platform, {}).get((channel_key, event_id))
            if not canonical_channel or rule is None:
                return jsonify({"error": "This event is not in the accepted list for this device platform."}), 400
            record_id_valid = (
                str(record_id).isdigit() and len(str(record_id)) <= 20
                if platform == "windows"
                else isinstance(record_id, str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", record_id)
            )
            if isinstance(record_id, bool) or not record_id_valid:
                return jsonify({"error": "Event record ID is invalid."}), 400
            try:
                event_time = _parse_agent_time(item.get("event_time"))
            except ValueError as error:
                return jsonify({"error": str(error)}), 400
            raw_ip = item.get("source_ip")
            source_ip = None
            if raw_ip not in (None, "", "-"):
                if not isinstance(raw_ip, str) or len(raw_ip) > 64:
                    return jsonify({"error": "Source IP is invalid."}), 400
                try:
                    source_ip = str(ipaddress.ip_address(raw_ip.strip()))
                except ValueError:
                    return jsonify({"error": "Source IP is invalid."}), 400
            destination_ip = None
            raw_destination_ip = item.get("destination_ip")
            if raw_destination_ip not in (None, "", "-"):
                if not isinstance(raw_destination_ip, str) or len(raw_destination_ip) > 64:
                    return jsonify({"error": "Destination IP is invalid."}), 400
                try:
                    destination_ip = str(ipaddress.ip_address(raw_destination_ip.strip()))
                except ValueError:
                    return jsonify({"error": "Destination IP is invalid."}), 400
            ports = {}
            for field in ("source_port", "destination_port"):
                raw_port = item.get(field)
                if raw_port in (None, "", "-"):
                    ports[field] = None
                elif (isinstance(raw_port, bool) or not str(raw_port).isdigit()
                      or not 0 <= int(raw_port) <= 65535):
                    return jsonify({"error": "Network port is invalid."}), 400
                else:
                    ports[field] = int(raw_port)
            raw_protocol = item.get("network_protocol")
            protocol = None
            if raw_protocol not in (None, "", "-"):
                if not isinstance(raw_protocol, str) or not raw_protocol.isdigit() or int(raw_protocol) > 255:
                    return jsonify({"error": "Network protocol is invalid."}), 400
                protocol = {"6": "TCP", "17": "UDP", "1": "ICMP"}.get(raw_protocol, f"IP protocol {int(raw_protocol)}")
            raw_direction = item.get("network_direction")
            direction = None
            if raw_direction not in (None, "", "-"):
                if raw_direction not in ("Inbound", "Outbound"):
                    return jsonify({"error": "Network direction is invalid."}), 400
                direction = raw_direction
            event_name, alert_level, alert_text = rule
            validated.append({
                "source_ref": f"{canonical_channel.casefold()}:{record_id}",
                "event_time": event_time.isoformat(timespec="seconds"),
                "channel": canonical_channel,
                "event_id": event_id,
                "source_ip": source_ip,
                "source_port": ports["source_port"],
                "destination_ip": destination_ip,
                "destination_port": ports["destination_port"],
                "network_protocol": protocol,
                "network_direction": direction,
                "event_name": event_name,
                "alert_level": alert_level,
                "alert_text": alert_text,
            })

        failed_login_id = 4625 if platform == "windows" else 1002
        successful_login_id = 4624 if platform == "windows" else 1001
        auth_source_ips = sorted({
            event["source_ip"] for event in validated
            if event["event_id"] in (failed_login_id, successful_login_id) and event["source_ip"]
        })
        # Capture prior failed-login timestamps before bulk insert so the current
        # batch is counted once, in its original order, during alert correlation.
        failed_times_by_ip = {source_ip: [] for source_ip in auth_source_ips}
        for offset in range(0, len(auth_source_ips), 400):
            ip_chunk = auth_source_ips[offset:offset + 400]
            placeholders = ", ".join("?" for _ in ip_chunk)
            history = db.execute(
                "SELECT source_ip, event_time FROM endpoint_events "
                "WHERE agent_id = ? AND event_id = ? AND source_ip IN (" + placeholders + ")",
                (agent["id"], failed_login_id, *ip_chunk),
            ).fetchall()
            for row in history:
                raw_time = row["event_time"]
                if isinstance(raw_time, datetime):
                    raw_time = raw_time.isoformat()
                try:
                    failed_times_by_ip.setdefault(row["source_ip"], []).append(_parse_agent_time(raw_time))
                except ValueError:
                    continue

        # A Windows agent can legitimately send a large backlog after reconnecting.
        # Inserting each event in its own PostgreSQL round trip can exceed Render's
        # worker timeout, leaving the device permanently unreported as online.
        # Use bounded multi-row inserts (560 parameters at most, below SQLite's
        # conservative 999-variable limit) and retain exact inserted IDs for alerts.
        inserted_ids = {}
        insert_columns = (
            "agent_id", "source_ref", "event_time", "channel", "event_id", "source_ip", "source_port",
            "destination_ip", "destination_port", "network_protocol", "network_direction", "event_name",
            "alert_level", "alert_text",
        )
        insert_template = "(" + ", ".join("?" for _ in insert_columns) + ")"
        insert_chunk_size = 40
        for offset in range(0, len(validated), insert_chunk_size):
            event_chunk = validated[offset:offset + insert_chunk_size]
            placeholders = ", ".join(insert_template for _ in event_chunk)
            parameters = []
            for event in event_chunk:
                parameters.extend((
                    agent["id"], event["source_ref"], event["event_time"], event["channel"], event["event_id"],
                    event["source_ip"], event["source_port"], event["destination_ip"], event["destination_port"],
                    event["network_protocol"], event["network_direction"], event["event_name"],
                    event["alert_level"], event["alert_text"],
                ))
            cursor = db.execute(
                "INSERT INTO endpoint_events (" + ", ".join(insert_columns) + ") VALUES " + placeholders +
                " ON CONFLICT(agent_id, source_ref) DO NOTHING RETURNING id, source_ref",
                tuple(parameters),
            )
            inserted_ids.update({row["source_ref"]: row["id"] for row in cursor.fetchall()})

        accepted = len(inserted_ids)
        alerts_created = 0
        alert_updates = []
        processed_refs = set()
        for event in validated:
            source_ref = event["source_ref"]
            inserted_id = inserted_ids.get(source_ref)
            if inserted_id is None:
                continue
            if source_ref in processed_refs:
                continue
            processed_refs.add(source_ref)
            source_ip = event["source_ip"]
            if source_ip and event["event_id"] in (failed_login_id, successful_login_id):
                event_time = _parse_agent_time(event["event_time"])
                prior_failures = failed_times_by_ip.setdefault(source_ip, [])
                if event["event_id"] == failed_login_id:
                    # The current failure is included in the five-minute count,
                    # matching the previous rule behavior (alert on the fifth).
                    prior_failures.append(event_time)
                    failures = sum(event_time - timedelta(minutes=5) <= stamp <= event_time for stamp in prior_failures)
                    if failures == 5:
                        event["alert_level"] = "High"
                        event["alert_text"] = f"Five failed {platform} sign-ins from the same IP within five minutes. Verify whether they were expected."
                        alert_updates.append((event["alert_level"], event["alert_text"], inserted_id))
                else:
                    failures = sum(event_time - timedelta(minutes=10) <= stamp < event_time for stamp in prior_failures)
                    if failures >= 5:
                        event["alert_level"] = "High"
                        event["alert_text"] = (
                            f"A {platform} sign-in succeeded after at least five failed sign-ins from the same source IP "
                            "within ten minutes. Verify the activity in the device's original logs; this correlation alone "
                            "does not confirm compromise."
                        )
                        alert_updates.append((event["alert_level"], event["alert_text"], inserted_id))
            if event["alert_level"]:
                alerts_created += 1
        if alert_updates:
            db.executemany(
                "UPDATE endpoint_events SET alert_level = ?, alert_text = ? WHERE id = ?",
                alert_updates,
            )

        # Keep the device event feed bounded by evicting only its oldest Info
        # rows when it exceeds capacity. Alert-level events remain until normal
        # 24-hour retention removes them, even if that means exceeding the cap.
        event_count = db.execute(
            "SELECT COUNT(*) AS count FROM endpoint_events WHERE agent_id = ?",
            (agent["id"],),
        ).fetchone()["count"]
        overflow = max(0, event_count - 2000)
        if overflow:
            db.execute(
                "DELETE FROM endpoint_events WHERE id IN ("
                "SELECT id FROM endpoint_events WHERE agent_id = ? "
                "AND COALESCE(alert_level, 'Info') = 'Info' "
                "ORDER BY created_at ASC, id ASC LIMIT ?"
                ")",
                (agent["id"], overflow),
            )

        desired_policy = _effective_domain_policy(db, agent["id"])
        policy_ack = payload.get("policy_ack")
        update_fields = ["last_seen_at = CURRENT_TIMESTAMP"]
        update_parameters = []
        if agent_version:
            update_fields.append("agent_version = ?")
            update_parameters.append(agent_version)
        if "warning_channels" in payload:
            update_fields.append("warning_channels = ?")
            update_parameters.append(",".join(warning_channels))
        if isinstance(policy_ack, dict):
            ack_revision = policy_ack.get("revision")
            ack_status = policy_ack.get("status")
            ack_error = policy_ack.get("error", "")
            if (ack_revision == desired_policy["revision"]
                    and ack_status in {"applied", "error", "unsupported"}
                    and isinstance(ack_error, str) and len(ack_error) <= 240
                    and not any(ord(char) < 32 for char in ack_error)):
                update_fields.extend(("policy_revision = ?", "policy_status = ?", "policy_error = ?"))
                update_parameters.extend((ack_revision, ack_status, ack_error if ack_status == "error" else ""))
                update_fields.append("policy_applied_at = " + ("CURRENT_TIMESTAMP" if ack_status == "applied" else "NULL"))
        update_parameters.append(agent["id"])
        db.execute(
            f"UPDATE endpoint_agents SET {', '.join(update_fields)} WHERE id = ?",
            tuple(update_parameters),
        )
        db.commit()
        return jsonify({
            "accepted": accepted,
            "alerts_created": alerts_created,
            "policy": {
                "revision": desired_policy["revision"],
                "blocked_domains": desired_policy["blocked_domains"],
                "warning_domains": desired_policy["warning_domains"],
                "allowed_domains": desired_policy["allowed_domains"],
            },
        })

    @app.route("/tools/ip", methods=["GET", "POST"])
    def scan_ip():
        # Preserve old bookmarks while removing the IP analysis feature.
        return redirect(url_for("scan_url"), code=302)

    @app.route("/tools/url", methods=["GET", "POST"])
    @scan_access
    def scan_url():
        return run_scan_page(
            module="URL Scanner",
            page_title="URL Scanner",
            description="Check threat-list matches, public page details, and published social links.",
            analyzer=analyze_url_live,
        )

    @app.route("/tools/file", methods=["GET", "POST"])
    @scan_access
    def analyze_uploaded_file():
        result = None
        rate_limited = False
        if request.method == "POST":
            if not validate_csrf():
                abort(400)
            uploaded = request.files.get("file")
            if uploaded is None or not uploaded.filename:
                flash("Choose a file to analyze.", "error")
            elif get_current_user() is None and guest_scans_remaining() == 0:
                rate_limited = True
                flash("You have used all 4 free scans. Sign in or create an account to continue scanning.", "error")
            elif get_current_user() is not None and scan_rate_limited(get_current_user()["id"]):
                rate_limited = True
                flash("Scan limit reached. Please wait until the next minute before scanning again.", "error")
            else:
                content = uploaded.stream.read(20 * 1024 * 1024 + 1)
                if len(content) > 20 * 1024 * 1024:
                    flash("The file is too large. Maximum file size is 20 MB.", "error")
                else:
                    from werkzeug.utils import secure_filename

                    try:
                        result = analyze_file(secure_filename(uploaded.filename), content)
                        external_scan = request.form.get("external_vendor_scan") == "yes"
                        result["external_scan"] = external_scan
                        api_key = current_app.config.get("VIRUSTOTAL_API_KEY", "")
                        if external_scan and api_key:
                            vt_report = virustotal_submit_file(
                                secure_filename(uploaded.filename), content, api_key
                            )
                            apply_file_virustotal_result(result, vt_report)
                        elif external_scan:
                            vt_report = virustotal_lookup("files", result["sha256"], api_key)
                            apply_file_virustotal_result(result, vt_report)
                        else:
                            # Local mode does not send the file or its hash to the external service.
                            result["virustotal"] = None
                    except ValueError as error:
                        flash(str(error), "error")
                    else:
                        user = get_current_user()
                        if user is None:
                            record_guest_scan()
                        else:
                            db = get_db()
                            scan_cursor = db.execute(
                                "INSERT INTO scans (user_id, module, target, risk, summary, analysis_details) "
                                "VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
                                (user["id"], "File Analyzer", result["target"], result["risk"],
                                 result["summary"], json.dumps(persisted_analysis_details(result), ensure_ascii=False)),
                            )
                            result["scan_id"] = scan_cursor.fetchone()["id"]
                            db.commit()

        return render_template("file_analyzer.html", page_title="File Analyzer", result=result), 429 if rate_limited else 200

    @app.route("/tools/logs", methods=["GET", "POST"])
    @scan_access
    def analyze_log_text():
        result = None
        submitted_text = ""
        nessus_content = None
        rate_limited = False
        input_valid = True
        if request.method == "POST":
            if not validate_csrf():
                abort(400)
            submitted_text = request.form.get("log_text", "")
            uploaded = request.files.get("log_file")
            has_upload = uploaded is not None and bool(uploaded.filename)
            if has_upload and submitted_text.strip():
                input_valid = False
                flash("Paste logs or upload one log file, not both.", "error")
            elif has_upload:
                from pathlib import Path

                suffix = Path(uploaded.filename).suffix.lower()
                if suffix == ".nessus":
                    nessus_content = uploaded.stream.read(10 * 1024 * 1024 + 1)
                    if len(nessus_content) > 10 * 1024 * 1024:
                        input_valid = False
                        nessus_content = None
                        flash("Scanner report is too large. Maximum size is 10 MB.", "error")
                    elif not nessus_content.strip():
                        input_valid = False
                        nessus_content = None
                        flash("The selected scanner report is empty.", "error")
                elif suffix not in {".log", ".txt", ".json", ".jsonl", ".csv"}:
                    input_valid = False
                    flash("Choose a supported scanner XML report or a .log, .txt, .json, .jsonl, or .csv file.", "error")
                else:
                    raw_log = uploaded.stream.read(160001)
                    if len(raw_log) > 160000:
                        input_valid = False
                        flash("Log file is too large. Maximum size is 40,000 text characters.", "error")
                    else:
                        try:
                            submitted_text = raw_log.decode("utf-8-sig")
                            if "\x00" in submitted_text:
                                raise ValueError("This looks like a binary file. Choose a plain-text log file.")
                            if not submitted_text.strip():
                                flash("The selected log file is empty. Choose a file with log lines.", "error")
                                submitted_text = ""
                                input_valid = False
                        except UnicodeDecodeError:
                            input_valid = False
                            flash("Could not read this file as UTF-8 text. Save it as UTF-8 and try again.", "error")
                        except ValueError as error:
                            input_valid = False
                            flash(str(error), "error")
            user = get_current_user()
            scan_submitted = input_valid and (bool(submitted_text.strip()) or nessus_content is not None)
            if scan_submitted and user is None and guest_scans_remaining() == 0:
                rate_limited = True
                submitted_text = ""
                nessus_content = None
                flash("You have used all 4 free scans. Sign in or create an account to continue scanning.", "error")
            elif scan_submitted and user is not None and scan_rate_limited(user["id"]):
                rate_limited = True
                submitted_text = ""
                nessus_content = None
                flash("Scan limit reached. Please wait until the next minute before scanning again.", "error")
            elif scan_submitted:
                try:
                    result = analyze_nessus_report(nessus_content) if nessus_content is not None else analyze_logs(submitted_text)
                    if nessus_content is None:
                        result = enrich_log_mitre_attack(result)
                except ValueError as error:
                    nessus_content = None
                    flash(str(error), "error")
                else:
                    if user is None:
                        record_guest_scan()
                    else:
                        db = get_db()
                        scan_cursor = db.execute(
                            "INSERT INTO scans (user_id, module, target, risk, summary, analysis_details) "
                            "VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
                            (user["id"], result.get("module", "Log Analysis"), result["target"], result["risk"],
                             result["summary"], json.dumps(persisted_analysis_details(result), ensure_ascii=False)),
                        )
                        result["scan_id"] = scan_cursor.fetchone()["id"]
                        db.commit()
                    submitted_text = ""

        return render_template(
            "log_analysis.html",
            page_title="Log Analysis",
            result=result,
            submitted_text=submitted_text,
        ), 429 if rate_limited else 200

    @app.get("/alerts-history")
    @login_required
    def alerts_history():
        user = get_current_user()
        alert_age_clause = (
            "events.created_at >= NOW() - INTERVAL '24 hours'"
            if current_app.config.get("DATABASE_URL")
            else "datetime(events.created_at) >= datetime('now', '-1 day')"
        )
        if user["role"] == "admin":
            db = get_db()
            scans = db.execute(
                "SELECT scans.id, scans.module, scans.target, scans.risk, scans.summary, scans.created_at, users.email, "
                "scans.user_hidden_at "
                "FROM scans JOIN users ON users.id = scans.user_id ORDER BY scans.id DESC"
            ).fetchall()
            endpoint_alerts = db.execute(
                "SELECT events.event_id, events.event_name, events.alert_level, events.alert_text, events.source_ip, "
                "events.event_time, agents.name AS agent_name, agents.platform, users.email AS account_email "
                "FROM endpoint_events AS events JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
                "JOIN users ON users.id = agents.user_id WHERE agents.revoked_at IS NULL AND events.alert_level IS NOT NULL "
                "AND " + alert_age_clause + " ORDER BY events.created_at DESC, events.id DESC"
            ).fetchall()
        else:
            db = get_db()
            scans = db.execute(
                "SELECT id, module, target, risk, summary, created_at "
                "FROM scans WHERE user_id = ? AND user_hidden_at IS NULL ORDER BY id DESC",
                (user["id"],),
            ).fetchall()
            endpoint_alerts = db.execute(
                "SELECT events.event_id, events.event_name, events.alert_level, events.alert_text, events.source_ip, "
                "events.event_time, agents.name AS agent_name, agents.platform "
                "FROM endpoint_events AS events JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
                "WHERE agents.user_id = ? AND agents.revoked_at IS NULL AND events.alert_level IS NOT NULL AND "
                + alert_age_clause + " ORDER BY events.created_at DESC, events.id DESC",
                (user["id"],),
            ).fetchall()
        endpoint_alerts = [
            dict(alert) | {"mitre_attack": mitre_attack_mappings(
                alert["platform"], alert["event_id"], alert["event_name"], alert["alert_text"]
            )}
            for alert in endpoint_alerts
        ]
        review_items = [scan for scan in scans if risk_level(scan["risk"]) in {"Low", "Medium", "High", "Critical"}]
        return render_template(
            "alerts_history.html",
            page_title="Alerts & History",
            scans=scans,
            review_items=review_items,
            endpoint_alerts=endpoint_alerts,
            admin_view=user["role"] == "admin",
        )

    @app.get("/tools/logs/investigation")
    @login_required
    def endpoint_investigation():
        """Show recent endpoint alert rules and conservative ATT&CK candidates."""
        user = get_current_user()
        db = get_db()
        platform_filter = request.args.get("platform", "all").strip().lower()
        severity_filter = request.args.get("severity", "all").strip().title()
        search = request.args.get("q", "").strip()[:120]
        if platform_filter not in {"all", "windows", "linux", "macos"}:
            abort(400, "Choose a supported platform.")
        if severity_filter not in {"All", "Critical", "High", "Medium", "Low", "Info"}:
            abort(400, "Choose a supported severity.")

        received_recently = (
            "events.created_at >= NOW() - INTERVAL '24 hours'"
            if current_app.config.get("DATABASE_URL")
            else "datetime(events.created_at) >= datetime('now', '-1 day')"
        )
        candidate_clause = """(
            events.alert_level IS NOT NULL
            OR (agents.platform = 'windows' AND events.event_id IN (1102, 4698, 4697, 7045, 4624, 4625))
            OR (agents.platform IN ('linux', 'macos') AND (
                events.event_id IN (1001, 1002, 1003, 1004)
                OR events.event_name IN ('AUE_sudo', 'sudo')
            ))
        )"""
        conditions = ["agents.revoked_at IS NULL", received_recently, candidate_clause]
        parameters = []
        if user["role"] != "admin":
            conditions.append("agents.user_id = ?")
            parameters.append(user["id"])
        if platform_filter != "all":
            conditions.append("agents.platform = ?")
            parameters.append(platform_filter)
        event_rows = db.execute(
            "SELECT events.id, events.source_ref, events.event_id, events.event_name, events.channel, events.alert_level, "
            "events.alert_text, events.source_ip, events.source_port, events.destination_ip, events.destination_port, "
            "events.network_protocol, events.network_direction, events.event_time, events.created_at, "
            "cases.status AS case_status, cases.analyst_notes, cases.updated_at AS case_updated_at, "
            "agents.id AS agent_id, agents.name AS agent_name, agents.platform, "
            "users.email AS account_email FROM endpoint_events AS events "
            "JOIN endpoint_agents AS agents ON agents.id = events.agent_id "
            "LEFT JOIN endpoint_investigation_cases AS cases ON cases.event_id = events.id "
            "JOIN users ON users.id = agents.user_id WHERE " + " AND ".join(conditions)
            + " ORDER BY events.created_at DESC, events.id DESC LIMIT 1000",
            tuple(parameters),
        ).fetchall()

        detections = []
        for row in event_rows:
            mappings = mitre_attack_mappings(
                row["platform"], row["event_id"], row["event_name"], row["alert_text"]
            )
            has_alert = bool(row["alert_level"])
            if not has_alert and not mappings:
                continue
            severity = row["alert_level"] or "Info"
            detection = dict(row) | {
                "severity": severity,
                "record_id": str(row["source_ref"]).rsplit(":", 1)[-1],
                "mitre_attack": mappings,
                "basis": "Configured alert rule" if has_alert else "ATT&CK candidate mapping",
            }
            if severity_filter != "All" and severity != severity_filter:
                continue
            if search:
                searchable = " ".join(str(value or "") for value in (
                    detection["agent_name"], detection["platform"], detection["event_name"],
                    detection["channel"], detection["event_id"], detection["source_ip"],
                    detection["alert_text"], *(mapping["id"] + " " + mapping["name"] for mapping in mappings),
                )).casefold()
                if search.casefold() not in searchable:
                    continue
            detections.append(detection)

        return render_template(
            "endpoint_investigation.html",
            page_title="Detection & Investigation",
            detections=detections,
            total_detections=len(detections),
            alert_count=sum(bool(item["alert_level"]) for item in detections),
            affected_devices=len({item["agent_id"] for item in detections}),
            technique_count=sum(len(item["mitre_attack"]) for item in detections),
            severity_counts={level: sum(item["severity"] == level for item in detections)
                             for level in ("Critical", "High", "Medium", "Low", "Info")},
            platform_filter=platform_filter,
            severity_filter=severity_filter,
            search=search,
            result_limit_reached=len(event_rows) == 1000,
            admin_view=user["role"] == "admin",
        )

    @app.post("/tools/logs/investigation/<int:event_id>/case")
    @login_required
    def save_endpoint_investigation_case(event_id):
        if not validate_csrf():
            abort(400)
        user = get_current_user()
        db = get_db()
        event_scope = ["events.id = ?", "agents.revoked_at IS NULL"]
        event_parameters = [event_id]
        if user["role"] != "admin":
            event_scope.append("agents.user_id = ?")
            event_parameters.append(user["id"])
        source_event = db.execute(
            "SELECT events.id FROM endpoint_events AS events "
            "JOIN endpoint_agents AS agents ON agents.id = events.agent_id WHERE "
            + " AND ".join(event_scope),
            tuple(event_parameters),
        ).fetchone()
        if source_event is None:
            abort(404)

        status = request.form.get("status", "").strip().lower()
        notes = request.form.get("analyst_notes", "").strip()
        if status not in {"open", "investigating", "resolved"}:
            abort(400, "Choose Open, Investigating, or Resolved.")
        if len(notes) > 2000 or any(ord(char) < 32 and char not in "\n\r\t" for char in notes):
            abort(400, "Notes must be 2,000 characters or fewer and contain no control characters.")
        db.execute(
            "INSERT INTO endpoint_investigation_cases (event_id, status, analyst_notes, updated_by, updated_at) "
            "VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP) ON CONFLICT(event_id) DO UPDATE SET "
            "status = excluded.status, analyst_notes = excluded.analyst_notes, "
            "updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP",
            (event_id, status, notes, user["id"]),
        )
        db.commit()
        flash("Investigation case updated.", "success")
        platform_filter = request.form.get("platform", "all")
        severity_filter = request.form.get("severity", "all")
        search = request.form.get("q", "")[:120]
        return redirect(url_for(
            "endpoint_investigation", platform=platform_filter,
            severity=severity_filter, q=search,
        ))

    @app.post("/history/clear")
    @login_required
    def clear_user_history():
        if not validate_csrf():
            abort(400)
        user = get_current_user()
        if user["role"] != "user":
            abort(403)

        db = get_db()
        cursor = db.execute(
            "UPDATE scans SET user_hidden_at = CURRENT_TIMESTAMP "
            "WHERE user_id = ? AND user_hidden_at IS NULL",
            (user["id"],),
        )
        db.commit()
        count = cursor.rowcount
        flash(f"Hid {count} scan record(s) from your account history. Admins can still view them.", "success")
        return redirect(url_for("alerts_history"))

    @app.get("/scans/<int:scan_id>")
    @login_required
    def scan_detail(scan_id):
        viewer = get_current_user()
        scan = get_db().execute(
            "SELECT scans.id, scans.user_id, scans.module, scans.target, scans.risk, scans.summary, "
            "scans.created_at, scans.user_hidden_at, scans.analysis_details, users.email "
            "FROM scans JOIN users ON users.id = scans.user_id WHERE scans.id = ?",
            (scan_id,),
        ).fetchone()
        if scan is None or (viewer["role"] != "admin" and (
            scan["user_id"] != viewer["id"] or scan["user_hidden_at"] is not None
        )):
            abort(404)
        details_value = scan["analysis_details"] or "{}"
        try:
            details = json.loads(details_value) if isinstance(details_value, str) else details_value
        except (TypeError, json.JSONDecodeError):
            details = {}
        # Older or partially-created scan rows may contain JSON null (or another
        # non-object value). Templates expect a mapping, including for optional
        # vendor-analysis fields, so normalize it before rendering the report.
        if not isinstance(details, dict):
            details = {}
        # Local-only scans persist a null vendor result. Normalize it so the
        # report template can safely read optional vendor fields.
        if not isinstance(details.get("virustotal"), dict):
            details["virustotal"] = {}
        elif not isinstance(details["virustotal"].get("stats"), dict):
            details["virustotal"]["stats"] = {}
        if isinstance(details, dict):
            if scan["module"] == "URL Scanner" and isinstance(details.get("facts"), dict):
                details["facts"] = concise_url_facts(details["facts"])
            if scan["module"] == "File Analyzer" and isinstance(details.get("facts"), dict):
                details["facts"] = {
                    key: value for key, value in details["facts"].items()
                    if key not in {
                        "CVSS Base score", "Byte entropy", "Static pattern groups matched",
                        "Antivirus / file reputation", "Relationship metadata read",
                        "Archive review", "Archive review cap", "Format-specific review",
                        "Printable strings",
                    }
                    and not key.startswith("PE ")
                }
            details = ensure_saved_log_summaries(details)
        return render_template(
            "scan_detail.html",
            page_title="Scan details",
            scan=scan,
            details=details if isinstance(details, dict) else {},
            admin_view=viewer["role"] == "admin",
        )

    @app.post("/scans/<int:scan_id>/refresh-file-analysis")
    @login_required
    def refresh_file_analysis(scan_id):
        if not validate_csrf():
            abort(400)
        automatic_check = request.args.get("auto") == "1"
        viewer = get_current_user()
        db = get_db()
        scan = db.execute(
            "SELECT id, user_id, module, risk, summary, user_hidden_at, analysis_details "
            "FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
        if scan is None or (viewer["role"] != "admin" and (
            scan["user_id"] != viewer["id"] or scan["user_hidden_at"] is not None
        )):
            abort(404)
        try:
            details = json.loads(scan["analysis_details"] or "{}")
        except (TypeError, json.JSONDecodeError):
            details = {}
        report = details.get("virustotal") if isinstance(details, dict) else None
        if scan["module"] != "File Analyzer" or not isinstance(report, dict) or report.get("status") != "Submitted":
            flash("This file scan has no pending vendor analysis to check.", "error")
            return redirect(url_for("scan_detail", scan_id=scan_id))

        analysis_id = report.get("analysis_id")
        api_key = current_app.config.get("VIRUSTOTAL_API_KEY", "")
        status = virustotal_file_analysis_status(analysis_id, api_key)
        if status != "Completed":
            if status != "Submitted" or not automatic_check:
                flash(
                    "Vendor analysis is still processing. Check again shortly; no verdict is shown until results are ready."
                    if status == "Submitted" else
                    "Could not check the vendor analysis right now. Your saved scan is unchanged; try again later.",
                    "info" if status == "Submitted" else "error",
                )
            return redirect(url_for("scan_detail", scan_id=scan_id))

        sha256 = details.get("sha256") if isinstance(details, dict) else None
        completed_report = virustotal_lookup("files", sha256, api_key)
        if completed_report.get("status") != "Report found":
            if not automatic_check:
                flash("Analysis finished, but the completed vendor report is not available yet. Please check again shortly.", "info")
            return redirect(url_for("scan_detail", scan_id=scan_id))

        pending_suffix = " The file was submitted through CyberShield's optional multi-engine analysis; vendor counts are not ready yet."
        base_summary = str(scan["summary"] or "").replace(pending_suffix, "")
        result = {
            "risk": scan["risk"],
            "summary": base_summary,
            "facts": details.get("facts", {}),
            "explanation": details.get("explanation", ""),
            "recommendations": details.get("recommendations", []),
        }
        apply_file_virustotal_result(result, completed_report)
        details.update(persisted_analysis_details({**details, **result, "virustotal": completed_report}))
        db.execute(
            "UPDATE scans SET risk = ?, summary = ?, analysis_details = ? WHERE id = ?",
            (result["risk"], result["summary"], json.dumps(details, ensure_ascii=False), scan_id),
        )
        db.commit()
        if not automatic_check:
            flash("Vendor results are ready. The report and verdict chart have been updated.", "success")
        return redirect(url_for("scan_detail", scan_id=scan_id))

    @app.post("/scans/<int:scan_id>/refresh-url-analysis")
    @login_required
    def refresh_url_analysis(scan_id):
        if not validate_csrf():
            abort(400)
        automatic_check = request.args.get("auto") == "1"
        viewer = get_current_user()
        db = get_db()
        scan = db.execute(
            "SELECT id, user_id, module, target, risk, summary, user_hidden_at, analysis_details FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
        if scan is None or (viewer["role"] != "admin" and (
            scan["user_id"] != viewer["id"] or scan["user_hidden_at"] is not None
        )):
            abort(404)
        try:
            details = json.loads(scan["analysis_details"] or "{}")
        except (TypeError, json.JSONDecodeError):
            details = {}
        report = details.get("virustotal") if isinstance(details, dict) else None
        if scan["module"] != "URL Scanner" or not isinstance(report, dict) or report.get("status") != "Submitted":
            if not automatic_check:
                flash("This URL scan has no pending vendor analysis to check.", "error")
            return redirect(url_for("scan_detail", scan_id=scan_id))

        completed_report = virustotal_analysis_lookup(
            report.get("analysis_id"), current_app.config.get("VIRUSTOTAL_API_KEY", "")
        )
        if completed_report.get("status") != "Report found":
            if not automatic_check:
                flash(
                    "Vendor analysis is still processing. This page will keep checking automatically."
                    if completed_report.get("status") == "Submitted" else
                    "Could not retrieve the vendor results yet. Your saved URL report is unchanged; try again shortly.",
                    "info" if completed_report.get("status") == "Submitted" else "error",
                )
            return redirect(url_for("scan_detail", scan_id=scan_id))

        result = {
            "risk": scan["risk"],
            "label": details.get("label", "URL review complete"),
            "summary": details.get("url_local_summary") or str(scan["summary"] or ""),
            "facts": concise_url_facts(details.get("facts", {})),
            "indicators": [
                item for item in details.get("indicators", [])
                if "submitted after you selected" not in str(item).lower()
            ],
            "recommendations": details.get("recommendations", []),
        }
        apply_url_threat_intel(result, completed_report)
        details.update(persisted_analysis_details({**details, **result, "virustotal": completed_report}))
        db.execute(
            "UPDATE scans SET risk = ?, summary = ?, analysis_details = ? WHERE id = ?",
            (result["risk"], result["summary"], json.dumps(details, ensure_ascii=False), scan_id),
        )
        db.commit()
        if not automatic_check:
            flash("Vendor results are ready. The chart and vendor list have been updated.", "success")
        return redirect(url_for("scan_detail", scan_id=scan_id))

    @app.get("/scans/<int:scan_id>/report.pdf")
    @login_required
    def download_scan_pdf(scan_id):
        viewer = get_current_user()
        scan = get_db().execute(
            "SELECT scans.id, scans.user_id, scans.module, scans.target, scans.risk, scans.summary, "
            "scans.created_at, scans.user_hidden_at, scans.analysis_details, users.email "
            "FROM scans JOIN users ON users.id = scans.user_id WHERE scans.id = ?",
            (scan_id,),
        ).fetchone()
        if scan is None or (viewer["role"] != "admin" and (
            scan["user_id"] != viewer["id"] or scan["user_hidden_at"] is not None
        )):
            abort(404)
        details_value = scan["analysis_details"] or "{}"
        try:
            details = json.loads(details_value) if isinstance(details_value, str) else details_value
        except (TypeError, json.JSONDecodeError):
            details = {}
        if not isinstance(details, dict):
            details = {}
        details = ensure_saved_log_summaries(details)
        if scan["module"] == "URL Scanner" and isinstance(details.get("facts"), dict):
            details["facts"] = concise_url_facts(details["facts"])
        if scan["module"] == "File Analyzer" and isinstance(details.get("facts"), dict):
            details["facts"] = {
                key: value for key, value in details["facts"].items()
                if key not in {
                    "CVSS Base score", "Byte entropy", "Static pattern groups matched",
                    "Antivirus / file reputation", "Relationship metadata read",
                    "Archive review", "Archive review cap", "Format-specific review",
                    "Printable strings",
                }
                and not key.startswith("PE ")
            }
        if viewer["role"] == "admin":
            record_admin_activity("Downloaded scan PDF", f"Scan #{scan_id}", f"Account: {scan['email']}")
        report = build_scan_pdf(scan, details, risk_level(scan["risk"]), ist_datetime(scan["created_at"]))
        return send_file(
            report,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"cybershield-scan-{scan_id}.pdf",
        )

    @app.post("/admin/history/clear-users")
    @admin_required
    def clear_user_scans():
        if not validate_csrf():
            abort(400)
        db = get_db()
        cursor = db.execute(
            "DELETE FROM scans WHERE user_id IN "
            "(SELECT id FROM users WHERE role = 'user')"
        )
        count = cursor.rowcount
        record_admin_activity("Cleared User scans", "All User accounts", f"Deleted {count} scan record(s).", commit=False)
        db.commit()
        flash(f"Cleared {count} scan record(s) from all User accounts.", "success")
        return redirect(url_for("alerts_history"))

    @app.post("/admin/history/clear-admins")
    @admin_required
    def clear_admin_scans():
        if not validate_csrf():
            abort(400)
        db = get_db()
        cursor = db.execute(
            "DELETE FROM scans WHERE user_id IN "
            "(SELECT id FROM users WHERE role = 'admin')"
        )
        count = cursor.rowcount
        record_admin_activity("Cleared Admin scans", "All Admin accounts", f"Deleted {count} scan record(s).", commit=False)
        db.commit()
        flash(f"Cleared {count} scan record(s) from Admin accounts.", "success")
        return redirect(url_for("alerts_history"))

    @app.get("/reports")
    @login_required
    def reports():
        user = get_current_user()
        if user["role"] == "admin":
            scans = get_db().execute(
                "SELECT scans.module, scans.target, scans.risk, scans.summary, scans.created_at, users.email, "
                "scans.user_hidden_at "
                "FROM scans JOIN users ON users.id = scans.user_id ORDER BY scans.id DESC"
            ).fetchall()
        else:
            scans = get_db().execute(
                "SELECT module, target, risk, summary, created_at "
                "FROM scans WHERE user_id = ? AND user_hidden_at IS NULL ORDER BY id DESC",
                (user["id"],),
            ).fetchall()
        module_counts = {}
        for scan in scans:
            module_counts[scan["module"]] = module_counts.get(scan["module"], 0) + 1
        risk_counts = {
            level: sum(risk_level(scan["risk"]) == level for scan in scans)
            for level in ("Info", "Low", "Medium", "High", "Critical")
        }
        return render_template(
            "reports.html",
            page_title="Reports",
            scans=scans,
            module_counts=module_counts,
            risk_counts=risk_counts,
            admin_view=user["role"] == "admin",
        )

    @app.get("/reports/download")
    @login_required
    def download_report():
        user = get_current_user()
        is_admin = user["role"] == "admin"
        if is_admin:
            scans = get_db().execute(
                "SELECT scans.module, scans.target, scans.risk, scans.summary, scans.created_at, users.email, "
                "scans.user_hidden_at "
                "FROM scans JOIN users ON users.id = scans.user_id ORDER BY scans.id DESC"
            ).fetchall()
        else:
            scans = get_db().execute(
                "SELECT module, target, risk, summary, created_at "
                "FROM scans WHERE user_id = ? AND user_hidden_at IS NULL ORDER BY id DESC",
                (user["id"],),
            ).fetchall()

        output = io.StringIO(newline="")
        writer = csv.writer(output)
        headers = (["User"] if is_admin else []) + ["Module", "Target", "Risk", "Summary", "Time (IST)"]
        writer.writerow(headers)
        for scan in scans:
            values = ([scan["email"]] if is_admin else []) + [
                display_module_name(scan["module"]),
                str(scan["target"]).replace("Nessus report:", "Scanner report:"),
                risk_level(scan["risk"]),
                str(scan["summary"]).replace("Nessus", "scanner"),
                ist_datetime(scan["created_at"]),
            ]
            writer.writerow([safe_csv_cell(value) for value in values])
        report = io.BytesIO(output.getvalue().encode("utf-8-sig"))
        report.seek(0)
        if is_admin:
            record_admin_activity("Downloaded workspace CSV report", "All accounts", f"Exported {len(scans)} scan record(s).")
        filename = f"cybershield-report-{datetime.now(INDIA_TIMEZONE):%Y%m%d-%H%M%S}.csv"
        return send_file(report, mimetype="text/csv; charset=utf-8", as_attachment=True, download_name=filename)

    @app.route("/admin/users", methods=["GET", "POST"])
    @admin_required
    def manage_users():
        if request.method == "POST":
            if not validate_csrf():
                abort(400)
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")

            if not valid_email(email):
                flash("Enter a valid email address.", "error")
            elif len(password) < 12:
                flash("Temporary password must be at least 12 characters.", "error")
            else:
                try:
                    db = get_db()
                    db.execute(
                        "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'user')",
                        (email, generate_password_hash(password)),
                    )
                    record_admin_activity("Created User account", email, commit=False)
                    db.commit()
                except INTEGRITY_ERRORS:
                    get_db().rollback()
                    flash("An account with this email address already exists.", "error")
                else:
                    flash("User account created successfully.", "success")
                    return redirect(url_for("manage_users"))

        users = get_db().execute(
            "SELECT users.id, users.email, users.role, users.created_at, "
            "COUNT(scans.id) AS scan_count FROM users "
            "LEFT JOIN scans ON scans.user_id = users.id "
            "GROUP BY users.id ORDER BY users.id"
        ).fetchall()
        return render_template("manage_users.html", users=users, page_title="Manage users")

    @app.post("/admin/users/reset-password")
    @admin_required
    def reset_user_password():
        if not validate_csrf():
            abort(400)
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not valid_email(email):
            flash("Enter a valid user email address.", "error")
        elif len(password) < 12:
            flash("Temporary password must be at least 12 characters.", "error")
        else:
            db = get_db()
            account = db.execute(
                "SELECT id FROM users WHERE LOWER(email) = LOWER(?) AND role = 'user'", (email,)
            ).fetchone()
            if account is None:
                flash("User account not found.", "error")
            else:
                password_hash = generate_password_hash(password)
                db.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (password_hash, account["id"]),
                )
                record_admin_activity("Reset User password", email, "Temporary password set; no password value was recorded.", commit=False)
                db.commit()
                flash("Temporary password reset. Share it privately and ask the user to change it after signing in.", "success")
        return redirect(url_for("manage_users"))

    @app.get("/health")
    def health():
        return jsonify(status="ok", app="CyberShield"), 200

    @app.get("/robots.txt")
    def robots_txt():
        content = (
            "User-agent: Google-InspectionTool\n"
            "Allow: /\n\n"
            "User-agent: *\n"
            "Allow: /\n"
            "Disallow: /dashboard\n"
            "Disallow: /admin/\n"
            "Disallow: /tools/\n"
            "Disallow: /alerts-history\n"
            "Disallow: /reports\n"
            "Disallow: /scans/\n"
            "Disallow: /account/\n"
            "Disallow: /setup\n"
            "Disallow: /forgot-password\n"
            "Disallow: /reset-password\n"
            "Sitemap: https://cybershield-kb.onrender.com/sitemap.xml\n"
        )
        response = app.response_class(content, mimetype="text/plain")
        # Prevent a CDN from retaining an older robots policy after it changes.
        response.headers["Cache-Control"] = "no-store, max-age=0"
        return response

    @app.get("/sitemap.xml")
    def sitemap_xml():
        content = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            '<url><loc>https://cybershield-kb.onrender.com/</loc></url>'
            '</urlset>'
        )
        return app.response_class(content, mimetype="application/xml")

    @app.errorhandler(403)
    def forbidden(_error):
        return render_template("error.html", code=403, message="You do not have permission to view this page."), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("error.html", code=404, message="This page could not be found."), 404

    @app.errorhandler(413)
    def request_too_large(_error):
        return render_template(
            "error.html",
            code=413,
            message="The upload request is too large. File Analyzer accepts files up to 20 MB; scanner XML reports are limited to 10 MB.",
        ), 413

    return app


def csrf_token():
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def brevo_is_configured():
    return bool(
        current_app.config.get("BREVO_API_KEY")
        and current_app.config.get("BREVO_SENDER_EMAIL")
    )


def send_password_reset_email(recipient, code):
    if not brevo_is_configured():
        return False
    api_key = current_app.config["BREVO_API_KEY"]
    sender_email = current_app.config["BREVO_SENDER_EMAIL"]
    payload = json.dumps({
        "sender": {"name": "CyberShield", "email": sender_email},
        "to": [{"email": recipient}],
        "subject": "Your CyberShield password reset code",
        "textContent": (
            f"Your CyberShield password reset code is {code}.\n\n"
            "It expires in 10 minutes and can be used only once. If you did not request it, ignore this email."
        ),
    })
    connection = None
    try:
        connection = http.client.HTTPSConnection("api.brevo.com", timeout=15)
        connection.request(
            "POST",
            "/v3/smtp/email",
            body=payload,
            headers={
                "accept": "application/json",
                "api-key": api_key,
                "content-type": "application/json",
            },
        )
        response = connection.getresponse()
        response.read()
        if not 200 <= response.status < 300:
            current_app.logger.error(
                "Brevo password reset delivery failed (HTTP %s).", response.status
            )
            return False
    except (OSError, http.client.HTTPException, ValueError):
        current_app.logger.error("Brevo password reset request failed before acceptance.")
        return False
    finally:
        if connection is not None:
            connection.close()
    return True


def password_reset_code_digest(user_id, code):
    secret = str(current_app.config["SECRET_KEY"]).encode("utf-8")
    payload = f"password-reset:{user_id}:{code}".encode("utf-8")
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def parse_utc_datetime(value):
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def load_secret_key(instance_path):
    configured_key = os.getenv("SECRET_KEY")
    if configured_key:
        return configured_key

    key_path = Path(instance_path) / "secret_key"
    if key_path.exists():
        return key_path.read_text(encoding="utf-8").strip()

    key = secrets.token_hex(32)
    key_path.write_text(key, encoding="utf-8")
    return key


def validate_csrf():
    expected = session.get("_csrf_token", "")
    supplied = request.form.get("csrf_token", "")
    return bool(expected and supplied and hmac.compare_digest(expected, supplied))


def make_password_token(password_hash):
    key = str(current_app.config["SECRET_KEY"]).encode("utf-8")
    return hmac.new(key, password_hash.encode("utf-8"), hashlib.sha256).hexdigest()


def get_current_user():
    if "current_user" not in g:
        user_id = session.get("user_id")
        if user_id is None:
            g.current_user = None
        else:
            account = get_db().execute(
                "SELECT id, email, role, password_hash FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            supplied_token = session.get("password_token", "")
            if account is None or not hmac.compare_digest(
                supplied_token, make_password_token(account["password_hash"])
            ):
                session.clear()
                g.current_user = None
            else:
                g.current_user = {key: account[key] for key in ("id", "email", "role")}
    return g.current_user


def has_users():
    return bool(get_db().execute("SELECT EXISTS(SELECT 1 FROM users) AS has_users").fetchone()["has_users"])


def valid_email(email):
    return len(email) <= 254 and "@" in email and " " not in email


def safe_csv_cell(value):
    """Prevent spreadsheet formulas when exporting user-controlled values."""
    text = "" if value is None else str(value)
    if text.lstrip(" \t\r\n")[:1] in {"=", "+", "-", "@"}:
        return "'" + text
    return text


def record_admin_activity(action, target="", details="", commit=True, actor=None):
    """Save an administrator action without recording credentials or secrets."""
    actor = actor or get_current_user()
    if actor is None or actor["role"] != "admin":
        return
    db = get_db()
    db.execute(
        "INSERT INTO admin_activity (actor_email, action, target, details) VALUES (?, ?, ?, ?)",
        (actor["email"], action[:120], str(target)[:300], str(details)[:500]),
    )
    if commit:
        db.commit()


def scan_rate_limited(user_id):
    """Allow five scan submissions per account in each UTC minute window."""
    db = get_db()
    now = datetime.now(timezone.utc)
    window_start = now.replace(second=0, microsecond=0).isoformat(sep=" ", timespec="seconds")
    cursor = db.execute(
        "INSERT INTO scan_rate_limits (user_id, window_start, request_count) VALUES (?, ?, 1) "
        "ON CONFLICT (user_id, window_start) DO UPDATE "
        "SET request_count = scan_rate_limits.request_count + 1 RETURNING request_count",
        (user_id, window_start),
    )
    request_count = cursor.fetchone()["request_count"]
    if current_app.config.get("DATABASE_URL"):
        db.execute("DELETE FROM scan_rate_limits WHERE window_start < NOW() - INTERVAL '1 day'")
    else:
        db.execute("DELETE FROM scan_rate_limits WHERE datetime(window_start) < datetime('now', '-1 day')")
    db.commit()
    return request_count > 5


def guest_scans_remaining():
    """Return the remaining guest scans for this signed browser session."""
    try:
        used = max(0, int(session.get("guest_scans_used", 0)))
    except (TypeError, ValueError):
        used = 0
    return max(0, GUEST_FREE_SCANS - used)


def record_guest_scan():
    """Count a successfully completed, non-persisted guest scan."""
    session["guest_scans_used"] = GUEST_FREE_SCANS - guest_scans_remaining() + 1


def scan_access(view):
    """Allow the scan pages to render for signed-in users and guests."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        return view(*args, **kwargs)
    return wrapped


def ist_datetime(value):
    """Format SQLite or PostgreSQL UTC timestamps as India Standard Time."""
    if not value:
        return ""
    if isinstance(value, str):
        try:
            timestamp = datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
    else:
        timestamp = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(INDIA_TIMEZONE).strftime("%Y-%m-%d %H:%M:%S")


def run_scan_page(module, page_title, description, analyzer):
    user = get_current_user()
    result = None
    submitted_value = ""
    rate_limited = False

    if request.method == "POST":
        if not validate_csrf():
            abort(400)
        submitted_value = request.form.get("target", "").strip()
        if submitted_value and user is None and guest_scans_remaining() == 0:
            rate_limited = True
            flash("You have used all 4 free scans. Sign in or create an account to continue scanning.", "error")
        elif submitted_value and user is not None and scan_rate_limited(user["id"]):
            rate_limited = True
            flash("Scan limit reached. Please wait until the next minute before scanning again.", "error")
        else:
            try:
                result = analyzer(submitted_value)
            except ValueError as error:
                flash(str(error), "error")
            except Exception:
                current_app.logger.exception("Scan analysis failed for module %s", module)
                flash("Analysis could not be completed. Please try again later. The failure was recorded for review.", "error")
            else:
                if user is None:
                    record_guest_scan()
                else:
                    try:
                        db = get_db()
                        scan_cursor = db.execute(
                            "INSERT INTO scans (user_id, module, target, risk, summary, analysis_details) "
                            "VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
                            (user["id"], module, result["target"], result["risk"], result["summary"],
                             json.dumps(persisted_analysis_details(result), ensure_ascii=False)),
                        )
                        result["scan_id"] = scan_cursor.fetchone()["id"]
                        db.commit()
                    except Exception:
                        get_db().rollback()
                        current_app.logger.exception("Could not save scan result for module %s", module)
                        result = None
                        flash("Analysis finished, but the report could not be saved. Please try again later.", "error")
                    else:
                        vendor_result = result.get("virustotal") or {}
                        if module == "URL Scanner" and vendor_result.get("status") == "Submitted":
                            return redirect(url_for("scan_detail", scan_id=result["scan_id"]))

    return render_template(
        "scanner.html",
        page_title=page_title,
        module=module,
        description=description,
        result=result,
        submitted_value=submitted_value,
    ), 429 if rate_limited else 200


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if get_current_user() is None:
            session.clear()
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = get_current_user()
        if user is None:
            session.clear()
            return redirect(url_for("login"))
        if user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapped


app = create_app()


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "1") == "1")
