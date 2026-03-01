"""Report API routes."""

from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

router = APIRouter()

# Import scan store from scans module
from routes.scans import scan_store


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
    """Download the report as a .md file."""
    if scan_id not in scan_store:
        raise HTTPException(status_code=404, detail="Scan not found")

    scan = scan_store[scan_id]
    if scan["status"] != "complete" or not scan.get("report"):
        raise HTTPException(status_code=400, detail="Report not available")

    hostname = urlparse(scan["targetUrl"]).hostname or "target"
    filename = f"phantom-assessment-{hostname}-{scan_id}.md"

    return Response(
        content=scan["report"],
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
