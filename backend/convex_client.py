"""Real-time event publisher — sends scan and agent events to Convex from the backend."""

import os
import time
import httpx

from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))

CONVEX_URL = os.getenv("CONVEX_URL", "")
CONVEX_DEPLOY_KEY = os.getenv("CONVEX_DEPLOY_KEY", "")

_client: httpx.AsyncClient | None = None


def _get_client() -> httpx.AsyncClient:
    global _client
    if _client is None or _client.is_closed:
        _client = httpx.AsyncClient(timeout=5)
    return _client


def _headers():
    headers = {"Content-Type": "application/json"}
    if CONVEX_DEPLOY_KEY:
        headers["Authorization"] = f"Convex {CONVEX_DEPLOY_KEY}"
    return headers


# === Scan pipeline event functions ===

async def emit_scan_event(scan_id: str, event_type: str, payload: dict, timestamp: float):
    """Publish a scan event to the Convex real-time store."""
    if not CONVEX_URL:
        return

    body = {
        "path": "mutations:emitScanEvent",
        "args": {
            "scanId": scan_id,
            "type": event_type,
            "payload": payload,
            "timestamp": timestamp,
        },
    }

    try:
        resp = await _get_client().post(f"{CONVEX_URL}/api/mutation", json=body, headers=_headers())
        if not resp.is_success:
            print(f"[convex-error] {event_type}: HTTP {resp.status_code}", flush=True)
    except Exception:
        pass


async def create_scan_record(scan_id: str, target_url: str):
    """Initialize a new scan record in Convex."""
    if not CONVEX_URL:
        return

    body = {
        "path": "mutations:createScan",
        "args": {
            "scanId": scan_id,
            "targetUrl": target_url,
            "status": "running",
            "riskScore": 0,
            "vulnCount": 0,
        },
    }

    try:
        resp = await _get_client().post(f"{CONVEX_URL}/api/mutation", json=body, headers=_headers())
        if resp.is_success:
            print(f"[convex] Scan {scan_id} created", flush=True)
        else:
            print(f"[convex-error] create scan: HTTP {resp.status_code}", flush=True)
    except Exception as e:
        print(f"[convex-error] create scan: {e}", flush=True)


async def update_scan_record(scan_id: str, **kwargs):
    """Modify an existing scan record in Convex."""
    if not CONVEX_URL:
        return

    args = {"scanId": scan_id}
    args.update(kwargs)
    body = {"path": "mutations:updateScan", "args": args}

    try:
        resp = await _get_client().post(f"{CONVEX_URL}/api/mutation", json=body, headers=_headers())
        if not resp.is_success:
            print(f"[convex-error] update scan: HTTP {resp.status_code}", flush=True)
    except Exception:
        pass


# === Agent coordination event functions ===

async def emit_agent_event(
    session_id: str,
    agent_id: str,
    agent_type: str,
    event_type: str,
    payload: dict,
    timestamp: float,
):
    """Publish an agent lifecycle event to Convex."""
    if not CONVEX_URL:
        return

    body = {
        "path": "mutations:emitAgentEvent",
        "args": {
            "sessionId": session_id,
            "agentId": agent_id,
            "agentType": agent_type,
            "eventType": event_type,
            "payload": payload,
            "timestamp": timestamp,
        },
    }

    try:
        resp = await _get_client().post(
            f"{CONVEX_URL}/api/mutation", json=body, headers=_headers()
        )
        if not resp.is_success:
            print(f"[convex-error] {event_type}: HTTP {resp.status_code}", flush=True)
    except Exception:
        pass


async def create_session_record(session_id: str, question: str):
    """Initialize a new session record in Convex."""
    if not CONVEX_URL:
        return

    body = {
        "path": "mutations:createSession",
        "args": {
            "sessionId": session_id,
            "question": question,
            "status": "running",
            "createdAt": time.time() * 1000,
        },
    }

    try:
        resp = await _get_client().post(
            f"{CONVEX_URL}/api/mutation", json=body, headers=_headers()
        )
        if resp.is_success:
            print(f"[convex] Session {session_id} created", flush=True)
        else:
            print(f"[convex-error] create session: HTTP {resp.status_code}", flush=True)
    except Exception as e:
        print(f"[convex-error] create session: {e}", flush=True)


async def update_session_record(session_id: str, **kwargs):
    """Modify an existing session record in Convex."""
    if not CONVEX_URL:
        return

    args = {"sessionId": session_id}
    args.update(kwargs)
    body = {"path": "mutations:updateSession", "args": args}

    try:
        resp = await _get_client().post(
            f"{CONVEX_URL}/api/mutation", json=body, headers=_headers()
        )
        if not resp.is_success:
            print(f"[convex-error] update session: HTTP {resp.status_code}", flush=True)
    except Exception:
        pass
