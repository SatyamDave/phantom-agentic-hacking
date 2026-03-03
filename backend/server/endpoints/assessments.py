"""Assessment API endpoints — start, query, and replay assessments."""

import asyncio
import uuid
import time
import json
import traceback
from datetime import datetime
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, field_validator

from engine.coordinator import run_assessment
from engine.realtime_publisher import broadcast_event

router = APIRouter()

# Bounded in-memory registry to prevent resource exhaustion
_MAX_ASSESSMENTS = 100
assessment_registry: dict = {}
event_archive: dict = {}


def _evict_stale_assessments():
    """Remove oldest finished assessments when registry exceeds capacity."""
    if len(assessment_registry) <= _MAX_ASSESSMENTS:
        return
    finished = sorted(
        [(k, v) for k, v in assessment_registry.items() if v.get("status") in ("complete", "failed")],
        key=lambda x: x[1].get("startedAt", ""),
    )
    for aid, _ in finished[:len(assessment_registry) - _MAX_ASSESSMENTS]:
        assessment_registry.pop(aid, None)
        event_archive.pop(aid, None)


class AssessmentRequest(BaseModel):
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
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Scheme '{parsed.scheme}' not allowed")
        return v


class AssessmentResponse(BaseModel):
    assessmentId: str
    status: str


def _normalize_url(url: str) -> str:
    """Ensure URL includes a protocol prefix."""
    url = url.strip()
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url
    return url.rstrip("/")


@router.post("", response_model=AssessmentResponse)
async def start_assessment(request: AssessmentRequest):
    """Launch a new assessment. Returns immediately while assessment runs in background."""
    assessment_id = str(uuid.uuid4())[:12]
    target_url = _normalize_url(request.url)

    _evict_stale_assessments()
    assessment_registry[assessment_id] = {
        "assessmentId": assessment_id,
        "targetUrl": target_url,
        "email": request.email,
        "status": "running",
        "startedAt": datetime.utcnow().isoformat(),
        "vulnCount": 0,
        "riskScore": 0,
        "report": None,
    }

    event_archive[assessment_id] = []

    async def _run():
        try:
            print(f"[assessment] Starting assessment {assessment_id} against {target_url}", flush=True)
            result = await run_assessment(assessment_id, target_url, request.email)
            assessment_registry[assessment_id].update({
                "status": "complete",
                "vulnCount": result.get("vulnCount", 0),
                "riskScore": result.get("riskScore", 0),
                "report": result.get("report"),
                "findings": result.get("findings", []),
                "completedAt": datetime.utcnow().isoformat(),
            })
            print(f"[assessment] Assessment {assessment_id} complete: {result.get('vulnCount', 0)} issues", flush=True)
        except Exception as e:
            print(f"[assessment] Assessment {assessment_id} failed: {e}", flush=True)
            traceback.print_exc()
            assessment_registry[assessment_id]["status"] = "failed"
            assessment_registry[assessment_id]["error"] = "Assessment failed. Check server logs for details."

    asyncio.create_task(_run())

    return AssessmentResponse(assessmentId=assessment_id, status="running")


@router.get("/{assessment_id}")
async def get_assessment(assessment_id: str):
    """Retrieve assessment status and findings."""
    if assessment_id not in assessment_registry:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return assessment_registry[assessment_id]


@router.post("/{assessment_id}/replay")
async def replay_assessment(assessment_id: str):
    """Re-emit stored events for replay mode at accelerated speed."""
    if assessment_id not in assessment_registry:
        raise HTTPException(status_code=404, detail="Assessment not found")

    events = event_archive.get(assessment_id, [])
    if not events:
        raise HTTPException(status_code=404, detail="No events stored for this assessment")

    replay_id = f"replay-{assessment_id}"

    async def _replay():
        if not events:
            return
        start_ts = events[0].get("timestamp", time.time() * 1000)
        for event in events:
            original_delay = (event.get("timestamp", start_ts) - start_ts) / 1000
            replay_delay = original_delay / 2
            if replay_delay > 0:
                await asyncio.sleep(replay_delay)
            await broadcast_event(replay_id, event["type"], event["payload"], time.time() * 1000)

    asyncio.create_task(_replay())
    return {"replayId": replay_id, "eventCount": len(events), "status": "replaying"}
