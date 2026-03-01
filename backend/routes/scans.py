"""Scan API routes."""

import asyncio
import uuid
import time
import json
import traceback
from datetime import datetime
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, field_validator

from scan_engine import run_scan
from convex_client import emit_scan_event

router = APIRouter()

# In-memory store (bounded to prevent DoS)
_MAX_SCANS = 100
scan_store: dict = {}
event_store: dict = {}


def _evict_old_scans():
    """Evict oldest completed scans when store exceeds limit."""
    if len(scan_store) <= _MAX_SCANS:
        return
    completed = sorted(
        [(k, v) for k, v in scan_store.items() if v.get("status") in ("complete", "failed")],
        key=lambda x: x[1].get("startedAt", ""),
    )
    for scan_id, _ in completed[:len(scan_store) - _MAX_SCANS]:
        scan_store.pop(scan_id, None)
        event_store.pop(scan_id, None)


class ScanRequest(BaseModel):
    url: str
    email: str = "demo@example.com"

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        v = v.strip()
        if not v.startswith("http://") and not v.startswith("https://"):
            v = "https://" + v
        parsed = urlparse(v)
        if not parsed.hostname:
            raise ValueError("Invalid URL: no hostname")
        # Block obviously dangerous schemes
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Scheme '{parsed.scheme}' not allowed")
        return v


class ScanResponse(BaseModel):
    scanId: str
    status: str


def _normalize_url(url: str) -> str:
    """Ensure URL has a protocol prefix."""
    url = url.strip()
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url
    return url.rstrip("/")


@router.post("", response_model=ScanResponse)
async def start_scan(request: ScanRequest):
    """Start a new scan. Returns immediately; scan runs in background."""
    scan_id = str(uuid.uuid4())[:12]
    target_url = _normalize_url(request.url)

    _evict_old_scans()
    scan_store[scan_id] = {
        "scanId": scan_id,
        "targetUrl": target_url,
        "email": request.email,
        "status": "running",
        "startedAt": datetime.utcnow().isoformat(),
        "vulnCount": 0,
        "riskScore": 0,
        "report": None,
    }

    event_store[scan_id] = []

    async def _run():
        try:
            print(f"[scan] Starting scan {scan_id} against {target_url}", flush=True)
            result = await run_scan(scan_id, target_url, request.email)
            scan_store[scan_id].update({
                "status": "complete",
                "vulnCount": result.get("vulnCount", 0),
                "riskScore": result.get("riskScore", 0),
                "report": result.get("report"),
                "findings": result.get("findings", []),
                "completedAt": datetime.utcnow().isoformat(),
            })
            print(f"[scan] Scan {scan_id} complete: {result.get('vulnCount', 0)} vulns", flush=True)
        except Exception as e:
            print(f"[scan] Scan {scan_id} failed: {e}", flush=True)
            traceback.print_exc()
            scan_store[scan_id]["status"] = "failed"
            scan_store[scan_id]["error"] = "Scan failed. Check server logs for details."

    # Use asyncio.create_task for proper background execution
    asyncio.create_task(_run())

    return ScanResponse(scanId=scan_id, status="running")


@router.get("/{scan_id}")
async def get_scan(scan_id: str):
    """Get scan status and findings."""
    if scan_id not in scan_store:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan_store[scan_id]


@router.post("/{scan_id}/replay")
async def replay_scan(scan_id: str):
    """Re-emit stored events for replay mode at 2x speed."""
    if scan_id not in scan_store:
        raise HTTPException(status_code=404, detail="Scan not found")

    events = event_store.get(scan_id, [])
    if not events:
        raise HTTPException(status_code=404, detail="No events stored for this scan")

    replay_id = f"replay-{scan_id}"

    async def _replay():
        if not events:
            return
        start_ts = events[0].get("timestamp", time.time() * 1000)
        for event in events:
            original_delay = (event.get("timestamp", start_ts) - start_ts) / 1000
            replay_delay = original_delay / 2
            if replay_delay > 0:
                await asyncio.sleep(replay_delay)
            await emit_scan_event(replay_id, event["type"], event["payload"], time.time() * 1000)

    asyncio.create_task(_replay())
    return {"replayId": replay_id, "eventCount": len(events), "status": "replaying"}
