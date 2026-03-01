"""Report API routes."""

from fastapi import APIRouter, HTTPException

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
