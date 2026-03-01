"""Base agent class with Bedrock integration and event emission."""

import time
import uuid
from convex_client import emit_agent_event


class BaseAgent:
    """Base class for all research agents."""

    agent_type: str = "base"

    def __init__(self, session_id: str, agent_id: str | None = None):
        self.session_id = session_id
        self.agent_id = agent_id or f"{self.agent_type}-{uuid.uuid4().hex[:8]}"

    async def emit(self, event_type: str, payload: dict):
        """Emit an event to Convex."""
        await emit_agent_event(
            session_id=self.session_id,
            agent_id=self.agent_id,
            agent_type=self.agent_type,
            event_type=event_type,
            payload=payload,
            timestamp=time.time() * 1000,
        )

    async def start(self):
        """Signal that this agent has started."""
        await self.emit("agent_started", {"message": f"{self.agent_type} agent activated"})

    async def think(self, thought: str):
        """Emit a thinking event."""
        await self.emit("thinking", {"message": thought})

    async def complete(self, summary: str):
        """Signal that this agent has completed."""
        await self.emit("agent_complete", {"message": summary})

    async def error(self, message: str):
        """Signal an error."""
        await self.emit("error", {"message": message})

    async def send_message(self, to_agent_type: str, message: str):
        """Emit a message_to event (inter-agent communication)."""
        await self.emit("message_to", {"to": to_agent_type, "message": message})
