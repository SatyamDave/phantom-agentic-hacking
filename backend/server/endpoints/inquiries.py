"""Inquiry API endpoints — research session management."""

import asyncio
import uuid
import traceback
from datetime import datetime

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from engine.inquiry_coordinator import run_inquiry
from engine.realtime_publisher import create_inquiry_record

router = APIRouter()

# In-memory registry for active inquiries
inquiry_registry: dict = {}


class InquiryRequest(BaseModel):
    question: str


class InquiryResponse(BaseModel):
    inquiryId: str
    status: str


@router.post("", response_model=InquiryResponse)
async def start_inquiry(request: InquiryRequest):
    """Launch a new research inquiry. Returns immediately while research runs in background."""
    inquiry_id = str(uuid.uuid4())[:12]
    question = request.question.strip()

    if not question:
        raise HTTPException(status_code=400, detail="Question is required")

    inquiry_registry[inquiry_id] = {
        "inquiryId": inquiry_id,
        "question": question,
        "status": "running",
        "startedAt": datetime.utcnow().isoformat(),
    }

    await create_inquiry_record(inquiry_id, question)

    async def _run():
        try:
            print(f"[inquiry] Starting research {inquiry_id}: {question[:80]}", flush=True)
            result = await run_inquiry(inquiry_id, question)
            inquiry_registry[inquiry_id]["status"] = "complete"
            inquiry_registry[inquiry_id]["completedAt"] = datetime.utcnow().isoformat()
            print(f"[inquiry] Research {inquiry_id} complete", flush=True)
        except Exception as e:
            print(f"[inquiry] Research {inquiry_id} failed: {e}", flush=True)
            traceback.print_exc()
            inquiry_registry[inquiry_id]["status"] = "failed"
            inquiry_registry[inquiry_id]["error"] = str(e)

    asyncio.create_task(_run())

    return InquiryResponse(inquiryId=inquiry_id, status="running")


@router.get("/{inquiry_id}")
async def get_inquiry(inquiry_id: str):
    """Retrieve inquiry status and results."""
    if inquiry_id not in inquiry_registry:
        raise HTTPException(status_code=404, detail="Inquiry not found")
    return inquiry_registry[inquiry_id]
