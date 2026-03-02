"""Foundation agent module providing Bedrock connectivity and real-time event broadcasting."""

import time
import uuid
from convex_client import emit_agent_event


class BaseAgent:
    """Parent class that all research agent implementations inherit from."""

    agent_type: str = "base"

    def __init__(self, session_id: str, agent_id: str | None = None):
        self.session_id = session_id
        self.agent_id = agent_id or f"{self.agent_type}-{uuid.uuid4().hex[:8]}"

    async def emit(self, event_type: str, payload: dict):
        """Publish an event to the Convex real-time backend."""
        await emit_agent_event(
            session_id=self.session_id,
            agent_id=self.agent_id,
            agent_type=self.agent_type,
            event_type=event_type,
            payload=payload,
            timestamp=time.time() * 1000,
        )

    async def start(self):
        """Broadcast that this agent has begun its work."""
        await self.emit("agent_started", {"message": f"{self.agent_type} agent activated"})

    async def think(self, thought: str):
        """Broadcast a reasoning step event."""
        await self.emit("thinking", {"message": thought})

    async def complete(self, summary: str):
        """Broadcast that this agent has finished its task."""
        await self.emit("agent_complete", {"message": summary})

    async def error(self, message: str):
        """Broadcast a failure notification."""
        await self.emit("error", {"message": message})

    async def send_message(self, to_agent_type: str, message: str):
        """Dispatch a message_to event for agent-to-agent coordination."""
        await self.emit("message_to", {"to": to_agent_type, "message": message})
