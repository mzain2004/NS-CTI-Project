from __future__ import annotations

from datetime import datetime, timezone
import json
import re
import uuid
from pathlib import Path
from jinja2 import Template

try:
    from weasyprint import HTML
    WEASYPRINT_AVAILABLE = True
except Exception:
    HTML = None
    WEASYPRINT_AVAILABLE = False

REPORTS_OUTPUT_PATH = Path("/tmp/reports")
REPORTS_OUTPUT_PATH.mkdir(parents=True, exist_ok=True)


async def generate_report(analysis_id: str, analyst_name: str = "Auto-Generated") -> dict:
    """
    Generate a complete report for the given analysis ID.
    """
    # The id names a folder. Letters and digits only, so it can't point anywhere else.
    if not re.fullmatch(r"[0-9A-Za-z]{1,64}", analysis_id):
        raise ValueError("Invalid analysis_id")

    # Load analysis data
    analysis_dir = Path(f"/tmp/samples/{analysis_id}")
    result_path = analysis_dir / "result.json"
    groq_path = analysis_dir / "groq.json"
    vt_path = analysis_dir / "virustotal.json"
    static_path = analysis_dir / "static.json"

    result_data = {}
    if result_path.exists():
        with open(result_path) as f:
            result_data = json.load(f)

    groq_data = {}
    if groq_path.exists():
        with open(groq_path) as f:
            groq_data = json.load(f)

    vt_data = {}
    if vt_path.exists():
        with open(vt_path) as f:
            vt_data = json.load(f)

    static_data = {}
    if static_path.exists():
        with open(static_path) as f:
            static_data = json.load(f)

    # Generate report ID
    report_id = str(uuid.uuid4())

    # Prepare IOC data from nested groq_analysis
    groq_analysis = result_data.get("groq_analysis") or groq_data
    iocs = groq_analysis.get("iocs", {}) if groq_analysis else {}
    ioc_lines = []
    for ip in iocs.get("ips", []):
        ioc_lines.append(f"IP: {ip}")
    for domain in iocs.get("domains", []):
        ioc_lines.append(f"DOMAIN: {domain}")
    for hash_val in iocs.get("hashes", []):
        ioc_lines.append(f"HASH: {hash_val}")
    for url in iocs.get("urls", []):
        ioc_lines.append(f"URL: {url}")

    # Save IOC file
    ioc_path = REPORTS_OUTPUT_PATH / f"{report_id}_iocs.txt"
    with open(ioc_path, "w") as f:
        f.write("\n".join(ioc_lines))

    # Generate HTML report
    template = Template("""<!DOCTYPE html>
    <html>
    <head>
        <title>NS-CTI Report</title>
        <style>
            body { font-family: sans-serif; }
            h1 { background: #1a1a2e; color: white; padding: 10px; }
            .badge { padding: 5px; border-radius: 5px; color: white; }
            .badge.low { background: #22c55e; }
            .badge.medium { background: #f59e0b; }
            .badge.high { background: #ef4444; }
            .badge.critical { background: #dc2626; }
        </style>
    </head>
    <body>
        <h1>NS-CTI Malware Analysis Report</h1>
        <p><strong>File:</strong> {{ file_name }}</p>
        <p><strong>SHA256:</strong> {{ sha256 }}</p>
        <p><strong>Generated At:</strong> {{ generated_at }}</p>
        <p><strong>Risk Level:</strong> <span class="badge {{ risk_level|lower }}">{{ risk_level }}</span></p>
        <p><strong>Analyst:</strong> {{ analyst }}</p>
    </body>
    </html>""", autoescape=True)

    html_content = template.render(
        file_name=result_data.get("file_name") or static_data.get("file_name", "Unknown"),
        sha256=analysis_id,
        generated_at=datetime.now(tz=timezone.utc).isoformat(),
        risk_level=(groq_analysis or {}).get("risk_level", "UNKNOWN"),
        analyst=analyst_name,
    )

    # Save PDF when WeasyPrint is available.
    pdf_path = REPORTS_OUTPUT_PATH / f"{report_id}.pdf"
    if WEASYPRINT_AVAILABLE:
        HTML(string=html_content).write_pdf(pdf_path)

    # Save JSON
    json_path = REPORTS_OUTPUT_PATH / f"{report_id}.json"
    with open(json_path, "w") as f:
        json.dump(result_data, f, indent=4)

    return {
        "report_id": report_id,
        "pdf_path": str(pdf_path) if WEASYPRINT_AVAILABLE else None,
        "json_path": str(json_path),
        "ioc_path": str(ioc_path),
    }
