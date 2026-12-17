"""Build a compact PDF for one saved CyberShield scan."""

from datetime import datetime, timezone
from html import escape
from collections import Counter
import re
from urllib.parse import urlsplit, urlunsplit

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.graphics.charts.piecharts import Pie
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _pdf_text(value):
    """Limit strings to printable WinAnsi characters supported by built-in fonts."""
    text = str(value or "")
    text = "".join(character if character in "\n\t" or ord(character) >= 32 else " " for character in text)
    return text.encode("cp1252", errors="replace").decode("cp1252")


def _severity_summary_chart(events):
    """Draw a compact pie chart using severity labels present in submitted logs."""
    aliases = {
        "CRITICAL": "Critical", "CRIT": "Critical", "ALERT": "Critical", "EMERGENCY": "Critical", "FATAL": "Critical",
        "HIGH": "High", "MEDIUM": "Medium", "MODERATE": "Medium", "LOW": "Low",
        "INFO": "Info", "INFORMATIONAL": "Info", "NOTICE": "Info", "WARNING": "Info", "WARN": "Info",
        "DEBUG": "Info", "VERBOSE": "Info", "ERROR": "Info", "ERR": "Info", "NONE": "Info", "NOT SPECIFIED": "Info",
    }
    normalized = Counter()
    if isinstance(events, dict):
        for label, count in events.items():
            try:
                normalized[aliases.get(str(label).upper(), "Info")] += int(count)
            except (TypeError, ValueError):
                continue
    else:
        for event in events:
            raw = str(event.get("severity") or "Info").upper()
            normalized[aliases.get(raw, "Info")] += 1
    labels = Counter({label: normalized.get(label, 0) for label in ("Critical", "High", "Medium", "Low", "Info")})
    chart_rows = [(label.upper(), labels[label]) for label in ("Critical", "High", "Medium", "Low", "Info") if labels[label] > 0]
    legend_rows = chart_rows
    width = 174 * mm
    height = 62 * mm
    drawing = Drawing(width, height)
    palette = {
        "CRITICAL": colors.HexColor("#bd2633"),
        "HIGH": colors.HexColor("#dc5a36"),
        "MEDIUM": colors.HexColor("#d58b16"),
        "LOW": colors.HexColor("#36a58a"),
        "INFO": colors.HexColor("#247aa5"),
    }
    if chart_rows:
        pie = Pie()
        pie.x = 2 * mm
        pie.y = 1 * mm
        pie.width = 56 * mm
        pie.height = 56 * mm
        pie.data = [count for _, count in chart_rows]
        pie.labels = [""] * len(chart_rows)
        pie.sideLabels = False
        pie.slices.strokeWidth = 0.5
        pie.slices.strokeColor = colors.white
        for index, (label, _) in enumerate(chart_rows):
            pie.slices[index].fillColor = palette.get(label, colors.HexColor("#247aa5"))
        drawing.add(pie)
    else:
        drawing.add(String(0, height / 2, "No recognized severity labels in the supplied records.", fontName="Helvetica", fontSize=8, fillColor=colors.HexColor("#263746")))
    for index, (label, count) in enumerate(legend_rows):
        y = height - (index + 1) * 8 * mm
        drawing.add(Rect(68 * mm, y, 3 * mm, 3 * mm, fillColor=palette.get(label, colors.HexColor("#247aa5")), strokeColor=None))
        drawing.add(String(74 * mm, y, f"{_pdf_text(label.title())}: {count}", fontName="Helvetica", fontSize=8, fillColor=colors.HexColor("#263746")))
    return drawing


def _vendor_verdict_chart(stats):
    """Draw vendor verdict counts without treating unavailable engines as clean."""
    stats = stats if isinstance(stats, dict) else {}
    malicious = max(0, int(stats.get("malicious", 0) or 0))
    suspicious = max(0, int(stats.get("suspicious", 0) or 0))
    harmless = max(0, int(stats.get("harmless", 0) or 0))
    undetected = max(0, int(stats.get("undetected", 0) or 0))
    total = sum(max(0, int(value or 0)) for value in stats.values() if isinstance(value, (int, float)))
    other = max(0, total - malicious - suspicious - harmless - undetected)
    rows = [
        ("Malicious", malicious, colors.HexColor("#d64550")),
        ("Suspicious", suspicious, colors.HexColor("#e59b2f")),
        ("Harmless", harmless, colors.HexColor("#2e9c70")),
        ("Undetected", undetected, colors.HexColor("#398bc4")),
        ("Other / unavailable", other, colors.HexColor("#718397")),
    ]
    rows = [(label, count, color) for label, count, color in rows if count > 0]
    if not total or not rows:
        return None
    width, height = 174 * mm, 52 * mm
    drawing = Drawing(width, height)
    pie = Pie()
    pie.x, pie.y, pie.width, pie.height = 2 * mm, 2 * mm, 46 * mm, 46 * mm
    pie.data = [count for _, count, _ in rows]
    pie.labels = [""] * len(rows)
    pie.sideLabels = False
    pie.slices.strokeWidth = 0.5
    pie.slices.strokeColor = colors.white
    for index, (_, _, color) in enumerate(rows):
        pie.slices[index].fillColor = color
    drawing.add(pie)
    drawing.add(String(57 * mm, 43 * mm, f"{total} vendor results", fontName="Helvetica-Bold", fontSize=9, fillColor=colors.HexColor("#263746")))
    for index, (label, count, color) in enumerate(rows):
        y = 33 * mm - index * 7 * mm
        drawing.add(Rect(57 * mm, y, 3 * mm, 3 * mm, fillColor=color, strokeColor=None))
        drawing.add(String(63 * mm, y, f"{_pdf_text(label)}: {count}", fontName="Helvetica", fontSize=8, fillColor=colors.HexColor("#263746")))
    return drawing


def build_scan_pdf(scan, details, risk_label, formatted_time):
    from io import BytesIO

    output = BytesIO()
    doc = SimpleDocTemplate(
        output, pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm,
        topMargin=17 * mm, bottomMargin=17 * mm, title="CyberShield Scan Report",
        author="CyberShield",
    )
    base = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle", parent=base["Title"], fontName="Helvetica-Bold", fontSize=20,
        leading=24, textColor=colors.HexColor("#0b2334"), alignment=TA_LEFT, spaceAfter=4 * mm,
    )
    heading_style = ParagraphStyle(
        "SectionHeading", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=12,
        leading=15, textColor=colors.HexColor("#087d91"), spaceBefore=4 * mm, spaceAfter=2 * mm,
    )
    body_style = ParagraphStyle(
        "ReportBody", parent=base["BodyText"], fontName="Helvetica", fontSize=9,
        leading=13, textColor=colors.HexColor("#263746"), spaceAfter=2 * mm,
        wordWrap="CJK",
    )
    small_style = ParagraphStyle("ReportSmall", parent=body_style, fontSize=8, leading=11)
    story = [
        Paragraph("CyberShield Scan Report", title_style),
        Paragraph("A concise record of the checks performed and the evidence available.", body_style),
        Spacer(1, 2 * mm),
    ]

    def paragraph(value, style=body_style):
        text = _pdf_text(value)
        text = text.replace("VirusTotal", "CyberShield multi-engine")
        text = text.replace("Nessus", "scanner")
        return Paragraph(escape(text).replace("\n", "<br/>"), style)

    def add_section(title, lines):
        title = title.replace("VirusTotal", "CyberShield multi-engine")
        title = title.replace("Nessus", "scanner")
        story.append(Paragraph(escape(title), heading_style))
        if not lines:
            story.append(paragraph("No details were saved for this section.", small_style))
            return
        for line in lines:
            text = _pdf_text(line)
            text = text.replace("VirusTotal", "CyberShield multi-engine")
            text = text.replace("Nessus", "scanner")
            story.append(Paragraph("- " + escape(text).replace("\n", "<br/>"), body_style))

    target = scan["target"]
    target = target.replace("Nessus report:", "Scanner report:")
    if scan["module"] == "URL Scanner":
        parsed_target = urlsplit(target if "://" in target else f"https://{target}")
        target = urlunsplit((parsed_target.scheme, parsed_target.netloc, parsed_target.path, "", ""))
    report_summary = scan["summary"]
    file_engine_report = details.get("virustotal") if scan["module"] == "File Analyzer" else None
    if isinstance(file_engine_report, dict) and file_engine_report.get("status") == "Report found":
        report_stats = file_engine_report.get("stats") or {}
        report_total = sum(value for value in report_stats.values() if isinstance(value, int))
        report_undetected = report_stats.get("undetected", 0)
        report_other = max(0, report_total - report_stats.get("malicious", 0) - report_stats.get("suspicious", 0) - report_stats.get("harmless", 0) - report_undetected)
        report_summary = (
            f"CyberShield's multi-engine results: {report_stats.get('malicious', 0)} malicious, "
            f"{report_stats.get('suspicious', 0)} suspicious, {report_stats.get('harmless', 0)} harmless, "
            f"{report_undetected} undetected, and {report_other} other/unavailable out of {report_total} vendor results. "
            "These results do not guarantee safety."
        )
    summary_rows = [
        [paragraph("Module", small_style), paragraph("Log Analysis" if scan["module"] == "Nessus Report" else scan["module"], body_style)],
        [paragraph("Risk", small_style), paragraph(risk_label, body_style)],
        [paragraph("Scanned", small_style), paragraph(f"{formatted_time} IST", body_style)],
        [paragraph("Target", small_style), paragraph(target, body_style)],
        [paragraph("Summary", small_style), paragraph(report_summary, body_style)],
    ]
    if "email" in scan.keys():
        summary_rows.insert(1, [paragraph("Account", small_style), paragraph(scan["email"], body_style)])
    summary = Table(summary_rows, colWidths=[31 * mm, 143 * mm], repeatRows=0, hAlign="LEFT")
    summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#edf4f7")),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd9df")),
        ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d8e3e8")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(summary)

    vt_report = details.get("virustotal")
    if isinstance(vt_report, dict):
        if vt_report.get("status") == "Report found":
            stats = vt_report.get("stats") or {}
            total = sum(value for value in stats.values() if isinstance(value, int))
            add_section("CyberShield multi-engine analysis", [
                f"Vendor counts: {stats.get('malicious', 0)} malicious; "
                f"{stats.get('suspicious', 0)} suspicious; {stats.get('harmless', 0)} harmless; "
                f"{stats.get('undetected', 0)} undetected; "
                f"{max(0, total - stats.get('malicious', 0) - stats.get('suspicious', 0) - stats.get('harmless', 0) - stats.get('undetected', 0))} other/unavailable.",
                "External engine data; this is not a CVSS score, and no result can guarantee safety.",
            ])
            vendor_chart = _vendor_verdict_chart(stats)
            if vendor_chart:
                story.append(Paragraph("Vendor verdict distribution", heading_style))
                story.append(vendor_chart)
            if vt_report.get("engines"):
                add_section("Vendor results", [
                    f"{item.get('name', 'Vendor')} — {item.get('category', 'unrated')}: {('No detection reported' if item.get('category') == 'undetected' and item.get('result') == 'No result' else item.get('result', 'No result'))}"
                    for item in vt_report["engines"] if isinstance(item, dict)
                ])
        elif vt_report.get("status") == "Submitted":
            add_section("CyberShield multi-engine analysis", [
                "Pending: the connected external service is still processing the submitted file. No clean or malicious verdict is available yet. Upload the same file again later without selecting the submit option to check for a completed report.",
            ])
        elif vt_report.get("status") == "No prior report":
            add_section("CyberShield multi-engine analysis", [
                "No existing hash report was found. The file was not uploaded for analysis, so its vendor reputation is unknown.",
            ])
        else:
            add_section("CyberShield multi-engine analysis", [
                f"{vt_report.get('status', 'Unavailable')}. No completed vendor score is available; CyberShield did not infer a clean verdict."
            ])

    if details.get("explanation") and scan["module"] != "URL Scanner":
        add_section("Detailed explanation", [details["explanation"]])
    if details.get("site_explanation") and scan["module"] != "URL Scanner":
        add_section("Website response details", [details["site_explanation"]])
    if details.get("social_links") is not None and scan["module"] == "URL Scanner":
        social_links = details.get("social_links") or []
        if details.get("social_links_checked"):
            social_text = [
                f"{item.get('platform', 'Social site')}: {item.get('url', '')}" for item in social_links
            ] or ["No recognized social links were found on the checked page."]
        else:
            social_text = ["Not checked because the website response was not HTML."]
        if social_links:
            social_text.append("Links are shown as published; account ownership was not verified.")
        if details.get("social_links_truncated") or details.get("social_links_incomplete"):
            social_text.append("The page review was limited; additional links may not be shown.")
        add_section("Public social links", social_text)
    if details.get("analysis_scope"):
        if scan["module"] == "Log Analysis":
            add_section("Analysis scope", ["Local text-pattern review only. CVEs, affected products, and scanner findings were not independently verified; no live threat-intelligence lookup was performed."])
        elif scan["module"] == "File Analyzer" and isinstance(file_engine_report, dict) and file_engine_report.get("status") == "Report found":
            add_section("Analysis scope", ["Local metadata and structural checks were performed in memory. CyberShield's connected multi-engine results came from a hash lookup; the file bytes were not uploaded or executed for this lookup."])
        else:
            add_section("Analysis scope", [details["analysis_scope"]])
    if details.get("findings"):
        add_section("Detailed static findings", [
            f"{item.get('severity', 'Review')} — {item.get('name', 'Finding')}: {item.get('detail', '')}"
            for item in details["findings"] if isinstance(item, dict)
        ])
    if details.get("nessus_findings"):
        story.append(Paragraph("Imported scanner severity distribution", heading_style))
        story.append(_severity_summary_chart(details.get("nessus_counts") or {}))
        story.append(paragraph("Counts and severities are imported from the uploaded scanner report. CyberShield did not run a network scan or independently verify the listed findings.", small_style))
        for index, finding in enumerate(details["nessus_findings"], start=1):
            plugin_name = _pdf_text(finding.get("plugin_name", "Unnamed finding"))
            plugin_id = _pdf_text(finding.get("plugin_id", "Not provided"))
            story.append(Paragraph(f"Finding {index}: {escape(plugin_name)} (Plugin {escape(plugin_id)})", heading_style))
            metadata = [
                ("Source severity", finding.get("severity", "Not specified")),
                ("Risk factor", finding.get("risk_factor", "Not specified")),
                ("Asset / IP", f"{finding.get('asset', 'Not provided')} / {finding.get('asset_ip', 'Not provided')}"),
                ("Operating system", finding.get("operating_system", "Not provided")),
                ("Port / protocol / service", f"{finding.get('port', 'Not provided')} / {finding.get('protocol', 'Not provided')} / {finding.get('service', 'Not provided')}"),
                ("Plugin family", finding.get("plugin_family", "Not provided")),
                ("CVE IDs", ", ".join(finding.get("cves", [])) or "Not provided"),
                ("CVSS v2 source score / vector", f"{finding.get('cvss2_score', 'Not provided')} / {finding.get('cvss2_vector', 'Not provided')}"),
                ("CVSS v2 temporal source score / vector", f"{finding.get('cvss2_temporal_score', 'Not provided')} / {finding.get('cvss2_temporal_vector', 'Not provided')}"),
                ("CVSS v3 source score / vector", f"{finding.get('cvss3_score_reported', 'Not provided')} / {finding.get('cvss3_vector', 'Not provided')}"),
                ("CVSS v3.1 calculated score", f"{finding.get('cvss3_score_calculated', 'Not calculated')} ({finding.get('cvss3_severity_calculated', 'Not assigned')})"),
                ("CVSS v3.1 calculation note", finding.get("cvss3_note", "Not provided")),
                ("CVSS v3 temporal score / vector", f"{finding.get('cvss3_temporal_score', 'Not provided')} / {finding.get('cvss3_temporal_vector', 'Not provided')}"),
                ("CVSS v4 source score / vector", f"{finding.get('cvss4_score_reported', 'Not provided')} / {finding.get('cvss4_vector', 'Not provided')}"),
                ("Plugin type / version", f"{finding.get('plugin_type', 'Not provided')} / {finding.get('plugin_version', 'Not provided')}"),
                ("Plugin published / modified", f"{finding.get('plugin_publication_date', 'Not provided')} / {finding.get('plugin_modification_date', 'Not provided')}"),
                ("Patch publication date", finding.get("patch_publication_date", "Not provided")),
                ("Exploit availability", finding.get("exploit_available", "Not provided")),
                ("Exploit frameworks", "; ".join(f"{key}: {value}" for key, value in finding.get("exploit_frameworks", {}).items()) or "Not provided"),
                ("References", "; ".join(f"{key}: {', '.join(value)}" for key, value in finding.get("references", {}).items()) or "Not provided"),
            ]
            detail_rows = [[paragraph(label, small_style), paragraph(value, small_style)] for label, value in metadata]
            metadata_table = Table(detail_rows, colWidths=[48 * mm, 126 * mm], hAlign="LEFT")
            metadata_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#edf4f7")),
                ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd9df")),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d8e3e8")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]))
            story.append(metadata_table)
            for label, key in (("Synopsis", "synopsis"), ("Description", "description"), ("Recommended solution", "solution"), ("Plugin output", "plugin_output")):
                value = finding.get(key)
                if value and value != "Not provided":
                    story.append(Paragraph(f"<b>{label}:</b> {escape(_pdf_text(value)).replace(chr(10), '<br/>')}", small_style))
    if details.get("log_events") and scan["module"] == "Log Analysis":
        events = details["log_events"]
        story.append(Paragraph("Log analysis summary", heading_style))
        story.append(paragraph(f"{len(events)} parsed record(s). Counts and fields below come only from the supplied log data.", small_style))
        if details.get("log_severity_counts"):
            story.append(_severity_summary_chart(details["log_severity_counts"]))
        counts = details.get("counts") or {}
        cves = sorted({str(cve).upper() for event in events for cve in event.get("cves", []) if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(cve), re.I)})
        ips = sorted({str(event.get(key)) for event in events for key in ("source_ip", "destination_ip") if event.get(key) not in (None, "Not present")})
        rows = [[paragraph("Measure", small_style), paragraph("Observed", small_style)]]
        for label, value in (
            ("Log lines reviewed", details.get("line_count", len(events))),
            ("Authentication failures", counts.get("authentication_failures", "Not available")),
            ("Repeated failure sources", counts.get("repeated_failure_sources", "Not available")),
            ("Failure sources followed by success", counts.get("failures_then_success", "Not available")),
            ("Unique source/destination IPs identified", len(ips)),
            ("Distinct CVE identifiers present", len(cves)),
            ("Reported vulnerability findings", details.get("facts", {}).get("Reported vulnerability findings", "Not available")),
            ("CVSS v3.1 vectors scored", details.get("facts", {}).get("CVSS v3.1 vectors scored", "Not available")),
        ):
            rows.append([paragraph(label, small_style), paragraph(str(value), small_style)])
        summary_table = Table(rows, colWidths=[95 * mm, 78 * mm], repeatRows=1, hAlign="LEFT")
        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2f2f5")),
            ("BOX", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd9df")),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d8e3e8")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(summary_table)
        if cves:
            story.append(paragraph("CVE IDs present: " + ", ".join(cves[:30]), small_style))
        if ips:
            story.append(paragraph("Identified IPs: " + ", ".join(ips[:30]), small_style))
        recommendations = [str(item) for item in details.get("recommendations", []) if item]
        if recommendations:
            story.append(Paragraph("Recommended actions", heading_style))
            for action_number, item in enumerate(recommendations[:5], start=1):
                story.append(paragraph(f"{action_number}. {item}", small_style))
        story.append(paragraph("CVE/CVSS values appear only when supplied. CVSS v3.1 is calculated only from a complete supplied vector; vulnerabilities and affected assets are not independently verified. This is a log review, not a scanner run.", small_style))

    if details.get("log_events") and scan["module"] != "Log Analysis":
        events = details["log_events"]
        if details.get("log_severity_counts"):
            story.append(KeepTogether([
                Paragraph("Log severity distribution", heading_style),
                _severity_summary_chart(details["log_severity_counts"]),
                paragraph("Missing or unmapped log severity labels are grouped under Info. Log severity is separate from CVSS vulnerability severity.", small_style),
            ]))
        log_section_heading = Paragraph("Parsed log events and network details", heading_style)
        for event_index, event in enumerate(events):
            source = event.get("source_ip", "Not present")
            if event.get("source_port") not in (None, "Not present"):
                source += f" port {event['source_port']}"
            destination = event.get("destination_ip", "Not present")
            if event.get("destination_port") not in (None, "Not present"):
                destination += f" port {event['destination_port']}"
            other_ips = ", ".join(event.get("other_ips", [])) or "Not present"
            cves = [value for value in event.get("cves", []) if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(value))]
            cve_links = "<br/>".join(
                f'<link href="https://nvd.nist.gov/vuln/detail/{escape(str(cve))}" color="#087d91">{escape(str(cve))}</link>'
                for cve in cves
            ) or "No CVE IDs"
            parsed_fields = "; ".join(
                f"{key}={value}" for key, value in event.get("fields", {}).items()
            ) or "No structured fields recognized"
            has_vulnerability_data = (
                bool(event.get("cves"))
                or event.get("cvss_vector_as_reported") not in (None, "Not present")
                or event.get("cvss_as_reported") not in (None, "Not present")
            )
            if has_vulnerability_data:
                cvss_parts = []
                if event.get("cvss_as_reported") not in (None, "Not present"):
                    cvss_parts.append(f"CVSS score as reported: {event.get('cvss_as_reported')} (not independently classified)")
                if event.get("cvss_base_calculated") not in (None, "Not calculated"):
                    cvss_parts.append(f"Calculated v3.1 Base: {event.get('cvss_base_calculated')} ({event.get('cvss_severity', 'Not assigned')})")
                if event.get("cvss_vector_as_reported") not in (None, "Not present"):
                    cvss_parts.append(f"Vector: {event.get('cvss_vector_as_reported')}")
                if event.get("cvss_note"):
                    cvss_parts.append(event["cvss_note"])
                cvss_details = "<br/>".join(escape(_pdf_text(part)) for part in cvss_parts) or "No CVSS supplied"
            else:
                cvss_details = "No CVSS supplied"
            event_rows = [
                [paragraph(f"Line {event.get('line', '?')} | {event.get('timestamp', 'Not present')} | {event.get('timestamp_status', 'Timestamp not validated')}", small_style), paragraph(f"Event ID: {event.get('event_id', 'Not present')} | Severity: {event.get('severity', 'Not specified')}", small_style)],
                [paragraph(f"Event: {event.get('event', 'Event')}", body_style), ""],
                [paragraph(f"Source: {source}", small_style), paragraph(f"Destination: {destination}", small_style)],
                [paragraph(f"Protocol: {event.get('protocol', 'Not present')}", small_style), paragraph(f"Other IPs: {other_ips}", small_style)],
                [Paragraph("<b>CVE IDs</b><br/>" + cve_links, small_style), Paragraph("<b>CVSS details</b><br/>" + cvss_details, small_style)],
                [paragraph(f"Extracted fields: {parsed_fields}", small_style), ""],
                [paragraph(f"Sanitized log line: {event.get('line_excerpt', '')}", small_style), ""],
            ]
            card = Table(event_rows, colWidths=[87 * mm, 87 * mm], hAlign="LEFT")
            card.setStyle(TableStyle([
                ("SPAN", (0, 1), (-1, 1)),
                ("SPAN", (0, 5), (-1, 5)),
                ("SPAN", (0, 6), (-1, 6)),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2f2f5")),
                ("TEXTCOLOR", (1, 0), (1, 0), colors.HexColor("#0b2334")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd9df")),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e1e9ed")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]))
            if event_index == 0:
                story.append(KeepTogether([log_section_heading, card, Spacer(1, 2 * mm)]))
            else:
                story.append(KeepTogether([card, Spacer(1, 2 * mm)]))
        has_vulnerability_data = any(
            event.get("cves")
            or event.get("cvss_as_reported") not in (None, "Not present")
            or event.get("cvss_vector_as_reported") not in (None, "Not present")
            for event in events
        )
        if has_vulnerability_data:
            story.append(Paragraph("Mitigation", heading_style))
            log4shell_present = any(
                "CVE-2021-44228" in (event.get("cves") or [])
                for event in events
            )
            if log4shell_present:
                story.append(paragraph("CVE-2021-44228 (Log4Shell): verify whether the affected application loads Apache log4j-core and confirm its runtime version. A log entry alone does not prove the application is vulnerable.", small_style))
                story.append(paragraph("1. If an affected version is present, upgrade to a currently supported Log4j 2.x release that includes this and later security fixes; do not stop at 2.15.0.  2. Rebuild and redeploy affected services, verify the loaded JAR version, then rescan.  3. Until patched, restrict exposure or isolate the service where safe. If exploitation is suspected, preserve logs and follow incident response.", small_style))
                source_links = (
                    ("Apache Log4j security advisories", "https://logging.apache.org/security.html"),
                    ("NIST NVD: CVE-2021-44228", "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"),
                    ("CISA KEV catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
                )
            else:
                story.append(paragraph("Confirm the affected product/version and finding in the source scanner; log text alone does not prove a system is vulnerable. If affected, follow the vendor advisory to patch, verify, and rescan. If patching is delayed, restrict exposure or isolate the service where safe. Prioritize CVEs in CISA KEV.", small_style))
                source_links = (
                    ("NIST NVD: CVE details and vendor references", "https://nvd.nist.gov/vuln/"),
                    ("CISA: actively exploited CVEs", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
                    ("CISA: response guidance", "https://www.cisa.gov/sites/default/files/publications/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf"),
                )
            for label, url in source_links:
                story.append(Paragraph(f'- <link href="{escape(url)}" color="#087d91">{escape(label)}</link>', small_style))
    elif scan["module"] == "Log Analysis" and not details.get("log_events"):
        add_section("Log detail availability", [
            "Line-level data is not available for this earlier scan because the original log text was not retained. Rerun the analysis to generate the expanded event report."
        ])

    facts = details.get("facts") or {}
    if scan["module"] == "URL Scanner" and isinstance(facts, dict):
        url_fact_labels = {
            "HTTP status", "Final URL", "Redirects followed", "Page title", "Meta description",
        }
        facts = {key: value for key, value in facts.items() if key in url_fact_labels}
    if scan["module"] == "File Analyzer" and isinstance(file_engine_report, dict) and file_engine_report.get("status") == "Report found":
        facts = dict(facts)
        report_stats = file_engine_report.get("stats") or {}
        report_total = sum(value for value in report_stats.values() if isinstance(value, int))
        report_undetected = report_stats.get("undetected", 0)
        report_other = max(0, report_total - report_stats.get("malicious", 0) - report_stats.get("suspicious", 0) - report_stats.get("harmless", 0) - report_undetected)
        for fact_label in ("VirusTotal detections", "CyberShield multi-engine results"):
            if fact_label in facts:
                facts[fact_label] = (
                    f"{report_stats.get('malicious', 0)} malicious; {report_stats.get('suspicious', 0)} suspicious; "
                    f"{report_stats.get('harmless', 0)} harmless; {report_undetected} undetected; "
                    f"{report_other} other/unavailable / {report_total} vendor results"
                )
        for fact_label in ("VirusTotal verdict", "CyberShield verdict"):
            if fact_label in facts:
                facts[fact_label] = (
                    f"No malicious or suspicious verdicts; {report_undetected} undetected, "
                    f"{report_other} other/unavailable. Not an absolute safety guarantee."
                )
    if details.get("sha256"):
        facts = {**facts, "SHA-256": details["sha256"]}
    if facts:
        fact_rows = [[paragraph("Finding", small_style), paragraph("Value", small_style)]]
        fact_rows.extend([[paragraph(key, small_style), paragraph(value, small_style)] for key, value in facts.items()])
        facts_table = Table(fact_rows, colWidths=[52 * mm, 122 * mm], repeatRows=1, hAlign="LEFT")
        facts_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2f2f5")),
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd9df")),
            ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d8e3e8")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        # Let long fact tables flow across pages instead of pushing the whole
        # table to the next page and leaving a large blank area behind.
        story.append(Paragraph("Checked facts", heading_style))
        story.append(facts_table)

    add_section("Observed indicators", details.get("indicators") or [])
    recommendations = list(details.get("recommendations") or [])
    if scan["module"] == "URL Scanner":
        # The local URL check and page fetch can produce nearly identical
        # generic advice. Merge that pair, while retaining specific actions
        # such as the warning for an HTTP password form.
        address_guidance = [
            item for item in recommendations
            if item.startswith("Confirm the website address independently")
            or item.startswith("Verify the domain through a trusted channel")
        ]
        if len(address_guidance) > 1:
            merged = (
                "Verify the exact domain through a trusted channel before signing in or sharing sensitive information; "
                "these public-page details are context, not a safety verdict."
            )
            first_index = next(i for i, item in enumerate(recommendations) if item in address_guidance)
            recommendations = [item for item in recommendations if item not in address_guidance]
            recommendations.insert(first_index, merged)
    add_section("Suggested next steps", recommendations)
    if details.get("redirect_chain"):
        add_section("Redirect path", details["redirect_chain"])
    def footer(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#627786"))
        footer_text = "Imported scanner report; findings were not independently verified." if scan["module"] == "Nessus Report" else "Limited checks only; a Normal result does not prove safety."
        canvas.drawString(18 * mm, 15 * mm, footer_text)
        canvas.drawString(18 * mm, 10 * mm, f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC} | CyberShield")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    output.seek(0)
    return output


def build_agent_events_pdf(events, generated_at, period_label, total_count, admin_view=False):
    """Build a concise endpoint agent event summary and compact event table."""
    from io import BytesIO

    output = BytesIO()
    page_width, _page_height = landscape(A4)
    page_margin = 13 * mm
    doc = SimpleDocTemplate(
        output, pagesize=landscape(A4), rightMargin=page_margin, leftMargin=page_margin,
        topMargin=12 * mm, bottomMargin=15 * mm,
        title="CyberShield Agent Event Report", author="CyberShield",
    )
    base = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "AgentReportTitle", parent=base["Title"], fontName="Helvetica-Bold", fontSize=18,
        leading=21, textColor=colors.HexColor("#0b2334"), alignment=TA_LEFT, spaceAfter=2 * mm,
    )
    heading_style = ParagraphStyle(
        "AgentReportHeading", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=10,
        leading=12, textColor=colors.HexColor("#087d91"), spaceBefore=3 * mm, spaceAfter=1.5 * mm,
    )
    body_style = ParagraphStyle(
        "AgentReportBody", parent=base["BodyText"], fontName="Helvetica", fontSize=8,
        leading=9.5, textColor=colors.HexColor("#263746"), wordWrap="CJK",
    )
    small_style = ParagraphStyle("AgentReportSmall", parent=body_style, fontSize=6.8, leading=8)
    table_style = ParagraphStyle("AgentReportTable", parent=body_style, fontSize=6.5, leading=7.5)

    def paragraph(value, style=body_style):
        safe_text = _pdf_text(value)
        return Paragraph(escape(safe_text).replace("\n", "<br/>"), style)

    alert_events = [event for event in events if event.get("alert_level")]
    alert_count = len(alert_events)
    devices = len({event.get("agent_name", "") for event in events if event.get("agent_name")})
    # Match the dashboard: events with no triggered alert rule are grouped as Info.
    # This is an event classification, not a CVSS vulnerability severity score.
    severity_counts = Counter(
        event.get("alert_level") or "Info" for event in events
    )
    severity_text = " · ".join(
        f"{label}: {severity_counts.get(label, 0)}"
        for label in ("Critical", "High", "Medium", "Low", "Info")
    ) if events else "No events in this report"
    story = [
        Paragraph("CyberShield Agent Report", title_style),
        paragraph(f"{period_label} · {generated_at} · {len(events)} events included / {total_count} available · {devices} devices · {alert_count} rule-based alerts", small_style),
        paragraph("The report window is based on receipt time. Buffered events may have earlier source timestamps.", small_style),
        Spacer(1, 2 * mm),
    ]
    overview_rows = [
        [paragraph("Event severity counts", small_style), paragraph(severity_text, body_style)],
    ]
    if admin_view:
        overview_rows.insert(0, [paragraph("Scope", small_style), paragraph("Workspace events across user accounts", body_style)])
    overview = Table(overview_rows, colWidths=[34 * mm, page_width - (2 * page_margin) - 34 * mm], hAlign="LEFT")
    overview.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#edf4f7")),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd9df")),
        ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d8e3e8")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.extend([
        overview,
        Paragraph("Event severity distribution", heading_style),
        paragraph("Events without a matching alert rule are grouped under Info. This is separate from CVSS vulnerability severity.", small_style),
    ])
    if events:
        story.append(_severity_summary_chart(severity_counts))
    else:
        story.append(paragraph("No events are available to chart for this period.", small_style))

    if alert_events:
        story.append(Paragraph("Alerts to review", heading_style))
        alert_groups = Counter(
            (
                str(event.get("event_id", "Not provided")),
                str(event.get("event_name", "Endpoint event")),
                str(event.get("alert_level") or "Alert"),
                str(event.get("alert_text") or "Review this event in the source operating system logs."),
            )
            for event in alert_events
        )
        alert_rows = [[
            paragraph("Event ID", small_style), paragraph("Alert", small_style),
            paragraph("Severity", small_style), paragraph("Count", small_style),
            paragraph("Reason", small_style),
        ]]
        for (event_id, event_name, severity, alert_text), count in alert_groups.most_common():
            alert_rows.append([
                paragraph(event_id, table_style), paragraph(event_name, table_style),
                paragraph(severity, table_style), paragraph(str(count), table_style),
                paragraph(alert_text, table_style),
            ])
        alert_table = Table(alert_rows, colWidths=[17 * mm, 43 * mm, 18 * mm, 14 * mm, page_width - (2 * page_margin) - 92 * mm], repeatRows=1, hAlign="LEFT")
        alert_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8f0f4")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#17384d")),
            ("BOX", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd9df")),
            ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#d8e3e8")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]))
        story.append(alert_table)
        story.append(Paragraph("Suggested response", heading_style))
        actions_by_id = {
            1102: "Confirm the log clear was authorized; review nearby security events.",
            1116: "Review Defender Protection History and confirm the recorded action.",
            4625: "Check repeated attempts from the source IP and verify affected accounts.",
            4624: "Confirm the successful sign-in after repeated failures was expected.",
            1002: "Review repeated SSH failures and the source IP in the operating system authentication logs.",
            1003: "Review the sudo authentication failure in the device's local security logs.",
        }
        action_lines = []
        for event_id in sorted({event.get("event_id") for event in alert_events if event.get("event_id") in actions_by_id}):
            action_lines.append(f"Event ID {event_id}: {actions_by_id[event_id]}")
        story.append(paragraph(" · ".join(action_lines) if action_lines else "Review each alert against the device's original event record."))
    else:
        story.extend([
            Paragraph("Alerts", heading_style),
            paragraph("No configured suspicious-event rule triggered in the included records. This does not prove the device is free of threats.", small_style),
        ])

    technique_details = {}
    for event in events:
        for mapping in event.get("mitre_attack", []):
            technique_id = mapping.get("id")
            if not technique_id or not mapping.get("name"):
                continue
            detail = technique_details.setdefault(technique_id, {
                "name": mapping.get("name", ""), "tactic": mapping.get("tactic", ""),
                "url": mapping.get("url", ""), "evidence": mapping.get("evidence", ""), "count": 0,
            })
            detail["count"] += 1
            if not detail["evidence"] and mapping.get("evidence"):
                detail["evidence"] = mapping["evidence"]
    story.append(Paragraph("MITRE ATT&amp;CK candidates", heading_style))
    if technique_details:
        mapping_rows = [[paragraph("Technique", small_style), paragraph("Tactic", small_style), paragraph("Events", small_style), paragraph("Evidence", small_style)]]
        for technique_id, detail in sorted(technique_details.items(), key=lambda item: (-item[1]["count"], item[0])):
            label = f"{technique_id} · {detail['name']}"
            if detail["url"].startswith("https://attack.mitre.org/techniques/"):
                technique_cell = Paragraph(f'<link href="{escape(detail["url"], quote=True)}" color="#087d91"><b>{escape(_pdf_text(label))}</b></link>', table_style)
            else:
                technique_cell = paragraph(label, table_style)
            mapping_rows.append([
                technique_cell, paragraph(detail["tactic"], table_style), paragraph(str(detail["count"]), table_style),
                paragraph(detail["evidence"] or "Event-based candidate; verify in context.", table_style),
            ])
        mapping_table = Table(mapping_rows, colWidths=[62 * mm, 49 * mm, 15 * mm, page_width - (2 * page_margin) - 126 * mm], repeatRows=1, hAlign="LEFT")
        mapping_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8f0f4")),
            ("BOX", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd9df")),
            ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#d8e3e8")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]))
        story.extend([mapping_table, paragraph("Candidate mappings are based on reported events and configured correlation rules; they do not confirm adversary behavior. Validate the source event before acting.", small_style)])
    else:
        story.append(paragraph("No current ATT&CK candidate rule matched these events. This does not mean the device is threat-free.", small_style))

    story.append(Paragraph("Activity summary by event", heading_style))
    grouped = {}
    for event in events:
        key = (
            str(event.get("agent_name", "Not provided")), str(event.get("platform", "Unknown")),
            str(event.get("event_id", "Not provided")), str(event.get("event_name", "Endpoint event")),
            str(event.get("alert_level") or "Info"), str(event.get("account_email", "")) if admin_view else "",
        )
        item = grouped.setdefault(key, {"count": 0, "latest": "", "sources": set(), "destinations": set(), "network": set(), "techniques": set()})
        item["count"] += 1
        event_time = str(event.get("event_time_ist", "Not provided"))
        if event_time > item["latest"]:
            item["latest"] = event_time
        if event.get("source_ip"):
            item["sources"].add(str(event["source_ip"]) + (":" + str(event["source_port"]) if event.get("source_port") is not None else ""))
        if event.get("destination_ip"):
            item["destinations"].add(str(event["destination_ip"]) + (":" + str(event["destination_port"]) if event.get("destination_port") is not None else ""))
        connection = " / ".join(str(value) for value in (event.get("network_protocol"), event.get("network_direction")) if value)
        if connection:
            item["network"].add(connection)
        item["techniques"].update(mapping.get("id", "") for mapping in event.get("mitre_attack", []) if mapping.get("id"))
    event_rows = [[paragraph(header, small_style) for header in ("Device", "Platform", "Event ID / name", "Severity", "Count", "Latest (IST)", "Network endpoints / protocol", "ATT&CK")]]
    for key, item in sorted(grouped.items(), key=lambda pair: (-pair[1]["count"], pair[0][0], pair[0][2])):
        device, platform, event_id, event_name, severity, account_email = key
        if admin_view and account_email:
            device = f"{device} · {account_email}"
        endpoints = []
        if item["sources"]:
            endpoints.append("Src: " + ", ".join(sorted(item["sources"])[:3]))
        if item["destinations"]:
            endpoints.append("Dst: " + ", ".join(sorted(item["destinations"])[:3]))
        network_summary = " · ".join(endpoints + sorted(item["network"])) or "Not present in source event"
        row = [
            paragraph(device, table_style), paragraph(platform, table_style),
            paragraph(f"{event_id} · {event_name}", table_style), paragraph(severity, table_style),
            paragraph(str(item["count"]), table_style), paragraph(item["latest"], table_style),
            paragraph(network_summary, table_style), paragraph(", ".join(sorted(item["techniques"])) or "—", table_style),
        ]
        event_rows.append(row)
    widths = [34 * mm, 17 * mm, 59 * mm, 18 * mm, 14 * mm, 28 * mm, 70 * mm, page_width - (2 * page_margin) - 240 * mm]
    event_table = Table(event_rows, colWidths=widths, repeatRows=1, hAlign="LEFT")
    event_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8f0f4")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#17384d")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7fafb")]),
        ("BOX", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd9df")),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d8e3e8")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]))
    story.append(event_table)

    if total_count > len(events):
        story.append(paragraph(f"This report includes the newest {len(events)} events out of {total_count} received during the selected period."))

    def footer(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#627786"))
        canvas.drawString(page_margin, 9 * mm, "Endpoint event telemetry; no CVE/CVSS scores inferred from log events.")
        canvas.drawRightString(page_width - page_margin, 9 * mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    output.seek(0)
    return output
