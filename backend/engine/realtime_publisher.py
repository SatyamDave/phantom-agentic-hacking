"""Real-time event publisher — broadcasts assessment and worker events to Convex from the backend.

Includes automatic retry with exponential backoff for transient failures,
and fire-and-forget semantics so event emission never blocks the assessment pipeline.
"""

import os
import time
import asyncio
import httpx

from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(__file__), '..', '..', '.env'))

CONVEX_URL = os.getenv("CONVEX_URL", "")
CONVEX_DEPLOY_KEY = os.getenv("CONVEX_DEPLOY_KEY", "")

_http_handle: httpx.AsyncClient | None = None
_MAX_EVENT_RETRIES = 2
_BACKOFF_BASE = 1.0


def _get_http_handle() -> httpx.AsyncClient:
    global _http_handle
    if _http_handle is None or _http_handle.is_closed:
        _http_handle = httpx.AsyncClient(
            timeout=httpx.Timeout(connect=5, read=10, write=5, pool=3),
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )
    return _http_handle


def _auth_headers():
    headers = {"Content-Type": "application/json"}
    if CONVEX_DEPLOY_KEY:
        headers["Authorization"] = f"Convex {CONVEX_DEPLOY_KEY}"
    return headers


async def _post_mutation(body: dict, label: str, retries: int = _MAX_EVENT_RETRIES):
    """Post a mutation to Convex with retry on transient failures."""
    if not CONVEX_URL:
        return

    client = _get_http_handle()
    url = f"{CONVEX_URL}/api/mutation"
    headers = _auth_headers()

    for attempt in range(retries + 1):
        try:
            resp = await client.post(url, json=body, headers=headers)
            if resp.is_success:
                return
            if resp.status_code in (429, 502, 503, 504) and attempt < retries:
                await asyncio.sleep(_BACKOFF_BASE * (attempt + 1))
                continue
            if not resp.is_success:
                print(f"[publisher-error] {label}: HTTP {resp.status_code}", flush=True)
            return
        except (httpx.ConnectError, httpx.ReadTimeout, httpx.ConnectTimeout, httpx.PoolTimeout):
            if attempt < retries:
                await asyncio.sleep(_BACKOFF_BASE * (attempt + 1))
                continue
            print(f"[publisher-error] {label}: connection failed after {retries+1} attempts", flush=True)
        except Exception as e:
            print(f"[publisher-error] {label}: {type(e).__name__}: {e}", flush=True)
            return


# === Assessment pipeline event functions ===

async def broadcast_event(assessment_id: str, event_type: str, payload: dict, timestamp: float):
    """Publish an assessment event to the Convex real-time store."""
    body = {
        "path": "mutations:emitAssessmentSignal",
        "args": {
            "assessmentId": assessment_id,
            "type": event_type,
            "payload": payload,
            "timestamp": timestamp,
        },
    }
    await _post_mutation(body, f"event:{event_type}")


async def create_assessment_record(assessment_id: str, target_url: str):
    """Initialize a new assessment record in Convex."""
    body = {
        "path": "mutations:createAssessment",
        "args": {
            "assessmentId": assessment_id,
            "targetUrl": target_url,
            "status": "running",
            "riskScore": 0,
            "issueCount": 0,
        },
    }
    await _post_mutation(body, "create_assessment")
    print(f"[publisher] Assessment {assessment_id} created", flush=True)


async def update_assessment_record(assessment_id: str, **kwargs):
    """Modify an existing assessment record in Convex."""
    args = {"assessmentId": assessment_id}
    args.update(kwargs)
    body = {"path": "mutations:updateAssessment", "args": args}
    await _post_mutation(body, "update_assessment")


# === Worker coordination event functions ===

async def emit_worker_event(
    inquiry_id: str,
    worker_id: str,
    worker_type: str,
    event_type: str,
    payload: dict,
    timestamp: float,
):
    """Publish a worker lifecycle event to Convex."""
    body = {
        "path": "mutations:emitWorkerSignal",
        "args": {
            "inquiryId": inquiry_id,
            "workerId": worker_id,
            "workerType": worker_type,
            "eventType": event_type,
            "payload": payload,
            "timestamp": timestamp,
        },
    }
    await _post_mutation(body, f"worker:{event_type}")


async def create_inquiry_record(inquiry_id: str, question: str):
    """Initialize a new inquiry record in Convex."""
    body = {
        "path": "mutations:createInquiry",
        "args": {
            "inquiryId": inquiry_id,
            "question": question,
            "status": "running",
            "createdAt": time.time() * 1000,
        },
    }
    await _post_mutation(body, "create_inquiry")
    print(f"[publisher] Inquiry {inquiry_id} created", flush=True)


async def update_inquiry_record(inquiry_id: str, **kwargs):
    """Modify an existing inquiry record in Convex."""
    args = {"inquiryId": inquiry_id}
    args.update(kwargs)
    body = {"path": "mutations:updateInquiry", "args": args}
    await _post_mutation(body, "update_inquiry")
