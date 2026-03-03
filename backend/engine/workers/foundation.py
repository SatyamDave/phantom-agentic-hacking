"""Foundation worker module providing LLM connectivity and real-time event broadcasting."""

import time
import uuid
from engine.realtime_publisher import emit_worker_event


class WorkerBase:
    """Parent class that all research worker implementations inherit from."""

    worker_type: str = "base"

    def __init__(self, inquiry_id: str, worker_id: str | None = None):
        self.inquiry_id = inquiry_id
        self.worker_id = worker_id or f"{self.worker_type}-{uuid.uuid4().hex[:8]}"

    async def emit(self, event_type: str, payload: dict):
        """Publish an event to the Convex real-time backend."""
        await emit_worker_event(
            inquiry_id=self.inquiry_id,
            worker_id=self.worker_id,
            worker_type=self.worker_type,
            event_type=event_type,
            payload=payload,
            timestamp=time.time() * 1000,
        )

    async def start(self):
        """Broadcast that this worker has begun its task."""
        await self.emit("agent_started", {"message": f"{self.worker_type} worker activated"})

    async def think(self, thought: str):
        """Broadcast a reasoning step event."""
        await self.emit("thinking", {"message": thought})

    async def complete(self, summary: str):
        """Broadcast that this worker has finished its task."""
        await self.emit("agent_complete", {"message": summary})

    async def error(self, message: str):
        """Broadcast a failure notification."""
        await self.emit("error", {"message": message})

    async def send_message(self, to_worker_type: str, message: str):
        """Dispatch a message_to event for worker-to-worker coordination."""
        await self.emit("message_to", {"to": to_worker_type, "message": message})
