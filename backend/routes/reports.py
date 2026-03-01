"""Report API routes."""

import io
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

import markdown2
from xhtml2pdf import pisa

router = APIRouter()

# Import scan store from scans module
from routes.scans import scan_store

# PDF stylesheet for professional pentest report look
PDF_CSS = """
@page {
    size: A4;
    margin: 2cm 2.5cm;
    @frame footer {
        -pdf-frame-content: footerContent;
        bottom: 0.5cm;
        margin-left: 2.5cm;
        margin-right: 2.5cm;
        height: 1cm;
    }
}
body {
    font-family: Helvetica, Arial, sans-serif;
    font-size: 10px;
    line-height: 1.6;
    color: #1a1a2e;
}
h1 {
    font-size: 22px;
    color: #0f0f23;
    border-bottom: 3px solid #e74c3c;
    padding-bottom: 8px;
    margin-top: 30px;
    margin-bottom: 12px;
    letter-spacing: -0.5px;
}
h2 {
    font-size: 16px;
    color: #1a1a2e;
    border-bottom: 1px solid #ddd;
    padding-bottom: 6px;
    margin-top: 24px;
    margin-bottom: 10px;
}
h3 {
    font-size: 13px;
    color: #2c3e50;
    margin-top: 18px;
    margin-bottom: 6px;
}
h4 {
    font-size: 11px;
    color: #34495e;
    margin-top: 12px;
    margin-bottom: 4px;
}
p {
    margin-bottom: 8px;
}
table {
    width: 100%;
    border-collapse: collapse;
    margin: 10px 0 16px 0;
    font-size: 9px;
}
th {
    background-color: #1a1a2e;
    color: white;
    padding: 6px 10px;
    text-align: left;
    font-weight: 600;
    font-size: 9px;
}
td {
    padding: 5px 10px;
    border-bottom: 1px solid #e0e0e0;
    font-size: 9px;
}
tr:nth-child(even) td {
    background-color: #f8f9fa;
}
code {
    background-color: #f0f0f0;
    padding: 1px 4px;
    border-radius: 3px;
    font-family: Courier, monospace;
    font-size: 9px;
    color: #c0392b;
}
pre {
    background-color: #1a1a2e;
    color: #a8e6cf;
    padding: 12px 14px;
    border-radius: 4px;
    font-family: Courier, monospace;
    font-size: 8.5px;
    line-height: 1.5;
    overflow-x: auto;
    white-space: pre-wrap;
    word-wrap: break-word;
    margin: 8px 0 14px 0;
}
pre code {
    background: none;
    color: inherit;
    padding: 0;
    font-size: 8.5px;
}
blockquote {
    border-left: 3px solid #e74c3c;
    margin: 10px 0;
    padding: 8px 14px;
    background-color: #fdf2f2;
    color: #333;
    font-size: 9.5px;
}
ul, ol {
    margin: 6px 0 10px 0;
    padding-left: 24px;
}
li {
    margin-bottom: 4px;
}
hr {
    border: none;
    border-top: 1px solid #ddd;
    margin: 20px 0;
}
strong {
    color: #1a1a2e;
}
.phantom-header {
    text-align: center;
    margin-bottom: 30px;
    padding: 20px 0;
    border-bottom: 2px solid #e74c3c;
}
.phantom-header h1 {
    border: none;
    color: #e74c3c;
    font-size: 28px;
    margin: 0 0 4px 0;
    padding: 0;
    letter-spacing: 4px;
}
.phantom-header p {
    color: #666;
    font-size: 10px;
    margin: 0;
}
.severity-critical { color: #e74c3c; font-weight: bold; }
.severity-high { color: #e67e22; font-weight: bold; }
.severity-medium { color: #f1c40f; font-weight: bold; }
.severity-low { color: #3498db; font-weight: bold; }
"""


def _markdown_to_pdf(markdown_text: str, hostname: str) -> bytes:
    """Convert markdown report to styled PDF bytes."""
    # Convert markdown to HTML
    html_body = markdown2.markdown(
        markdown_text,
        extras=[
            "tables",
            "fenced-code-blocks",
            "code-friendly",
            "cuddled-lists",
            "header-ids",
            "strike",
            "task_list",
        ],
    )

    # Add severity color classes
    html_body = html_body.replace("🔴", '<span class="severity-critical">●</span>')
    html_body = html_body.replace("🟠", '<span class="severity-high">●</span>')
    html_body = html_body.replace("🟡", '<span class="severity-medium">●</span>')
    html_body = html_body.replace("🔵", '<span class="severity-low">●</span>')

    # Build full HTML document
    html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8"/>
    <style>{PDF_CSS}</style>
</head>
<body>
    <div class="phantom-header">
        <h1>PHANTOM</h1>
        <p>Autonomous Security Assessment Report</p>
    </div>
    {html_body}
    <div id="footerContent" style="text-align: center; font-size: 7px; color: #999;">
        PHANTOM Autonomous Security Assessment — {hostname} — CONFIDENTIAL
    </div>
</body>
</html>"""

    # Convert HTML to PDF
    pdf_buffer = io.BytesIO()
    pisa_status = pisa.CreatePDF(io.StringIO(html), dest=pdf_buffer)

    if pisa_status.err:
        raise RuntimeError(f"PDF generation failed with {pisa_status.err} errors")

    return pdf_buffer.getvalue()


@router.get("/{scan_id}")
async def get_report(scan_id: str):
    """Get the final report for a completed scan."""
    if scan_id not in scan_store:
        raise HTTPException(status_code=404, detail="Scan not found")

    scan = scan_store[scan_id]
    if scan["status"] != "complete":
        raise HTTPException(status_code=400, detail=f"Scan is {scan['status']}, not complete")

    if not scan.get("report"):
        raise HTTPException(status_code=404, detail="Report not yet generated")

    return {
        "scanId": scan_id,
        "targetUrl": scan["targetUrl"],
        "report": scan["report"],
        "vulnCount": scan["vulnCount"],
        "riskScore": scan["riskScore"],
    }


@router.get("/{scan_id}/download")
async def download_report(scan_id: str):
    """Download the report as a professionally styled PDF."""
    if scan_id not in scan_store:
        raise HTTPException(status_code=404, detail="Scan not found")

    scan = scan_store[scan_id]
    if scan["status"] != "complete" or not scan.get("report"):
        raise HTTPException(status_code=400, detail="Report not available")

    hostname = urlparse(scan["targetUrl"]).hostname or "target"
    filename = f"phantom-assessment-{hostname}-{scan_id[:8]}.pdf"

    try:
        pdf_bytes = _markdown_to_pdf(scan["report"], hostname)
    except Exception as e:
        # Fallback to markdown download if PDF generation fails
        print(f"[report-pdf-error] {e}, falling back to markdown")
        md_filename = f"phantom-assessment-{hostname}-{scan_id[:8]}.md"
        return Response(
            content=scan["report"],
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{md_filename}"'},
        )

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
