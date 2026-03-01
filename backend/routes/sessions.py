"""Session API routes."""

import asyncio
import uuid
import traceback
from datetime import datetime

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from research_engine import run_research
from convex_client import create_session_record

router = APIRouter()

# In-memory store
session_store: dict = {}


class SessionRequest(BaseModel):
    question: str


class SessionResponse(BaseModel):
    sessionId: str
    status: str


@router.post("", response_model=SessionResponse)
async def start_session(request: SessionRequest):
    """Start a new research session. Returns immediately; research runs in background."""
    session_id = str(uuid.uuid4())[:12]
    question = request.question.strip()

    if not question:
        raise HTTPException(status_code=400, detail="Question is required")

    session_store[session_id] = {
        "sessionId": session_id,
        "question": question,
        "status": "running",
        "startedAt": datetime.utcnow().isoformat(),
    }

    # Create session in Convex
    await create_session_record(session_id, question)

    async def _run():
        try:
            print(f"[session] Starting research {session_id}: {question[:80]}", flush=True)
            result = await run_research(session_id, question)
            session_store[session_id]["status"] = "complete"
            session_store[session_id]["completedAt"] = datetime.utcnow().isoformat()
            print(f"[session] Research {session_id} complete", flush=True)
        except Exception as e:
            print(f"[session] Research {session_id} failed: {e}", flush=True)
            traceback.print_exc()
            session_store[session_id]["status"] = "failed"
            session_store[session_id]["error"] = str(e)

    asyncio.create_task(_run())

    return SessionResponse(sessionId=session_id, status="running")


@router.get("/{session_id}")
async def get_session(session_id: str):
    """Get session status."""
    if session_id not in session_store:
        raise HTTPException(status_code=404, detail="Session not found")
    return session_store[session_id]
