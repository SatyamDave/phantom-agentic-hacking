"""Structured Logging & Trace Visualization.

Provides:
- Structured logger with trace ID propagation
- Complete trace for every agent decision
- No silent failures with comprehensive error handling
- CLI + API parity
"""

import asyncio
import time
import json
import traceback
import uuid
import sys
from dataclasses import dataclass, field
from typing import Optional, Any, Callable
from enum import Enum
from datetime import datetime
import logging


class LogLevel(Enum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class TraceEvent(Enum):
    DECISION = "decision"
    ACTION = "action"
    THOUGHT = "thought"
    RESULT = "result"
    ERROR = "error"
    TOOL_CALL = "tool_call"


@dataclass
class TraceEntry:
    """Single trace entry."""

    trace_id: str
    timestamp: float
    event: str
    agent: str
    data: dict
    parent_span: Optional[str] = None
    span_id: Optional[str] = None


@dataclass
class AgentDecision:
    """Recorded agent decision."""

    decision_id: str
    agent: str
    context: dict
    reasoning: str
    action: str
    timestamp: float
    confidence: float = 1.0
    alternatives_considered: list[str] = field(default_factory=list)


class StructuredLogger:
    """Structured logger with trace propagation."""

    def __init__(self, service: str = "phantom"):
        self.service = service
        self.trace_id: str = ""
        self.current_span: Optional[str] = None
        self.entries: list[TraceEntry] = []
        self.decisions: list[AgentDecision] = []

        # Configure logging
        self._logger = logging.getLogger(f"phantom.{service}")
        self._logger.setLevel(logging.DEBUG)

        if not self._logger.handlers:
            handler = logging.StreamHandler(sys.stdout)
            handler.setFormatter(
                logging.Formatter(
                    "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                    datefmt="%Y-%m-%d %H:%M:%S",
                )
            )
            self._logger.addHandler(handler)

    def set_trace_id(self, trace_id: str):
        """Set trace ID for propagation."""
        self.trace_id = trace_id

    async def trace(
        self,
        event: TraceEvent,
        agent: str,
        data: dict,
        span_id: str = None,
    ):
        """Record a trace entry."""
        entry = TraceEntry(
            trace_id=self.trace_id,
            timestamp=time.time(),
            event=event.value,
            agent=agent,
            data=data,
            parent_span=self.current_span,
            span_id=span_id or str(uuid.uuid4())[:8],
        )
        self.entries.append(entry)
        self.current_span = entry.span_id

        # Also log to standard logger
        self._logger.debug(f"[{agent}] {event.value}: {json.dumps(data)[:200]}")

    async def log_decision(
        self,
        agent: str,
        context: dict,
        reasoning: str,
        action: str,
        confidence: float = 1.0,
        alternatives: list[str] = None,
    ):
        """Log an agent decision."""
        decision = AgentDecision(
            decision_id=str(uuid.uuid4()),
            agent=agent,
            context=context,
            reasoning=reasoning,
            action=action,
            timestamp=time.time(),
            confidence=confidence,
            alternatives_considered=alternatives or [],
        )
        self.decisions.append(decision)

        await self.trace(
            TraceEvent.DECISION,
            agent,
            {
                "decision_id": decision.decision_id,
                "reasoning": reasoning[:500],
                "action": action,
                "confidence": confidence,
            },
        )

    async def error(
        self,
        agent: str,
        error: Exception,
        context: dict = None,
    ):
        """Log an error with full context."""
        error_data = {
            "error_type": type(error).__name__,
            "error_message": str(error),
            "context": context or {},
        }

        await self.trace(
            TraceEvent.ERROR,
            agent,
            error_data,
        )

        self._logger.error(
            f"[{agent}] ERROR: {error_data['error_type']}: {error_data['error_message']}"
        )

    def get_trace(self) -> list[dict]:
        """Get complete trace."""
        return [
            {
                "trace_id": e.trace_id,
                "timestamp": e.timestamp,
                "event": e.event,
                "agent": e.agent,
                "data": e.data,
                "span_id": e.span_id,
                "parent_span": e.parent_span,
            }
            for e in self.entries
        ]

    def get_decisions(self) -> list[dict]:
        """Get all decisions."""
        return [
            {
                "decision_id": d.decision_id,
                "agent": d.agent,
                "context": d.context,
                "reasoning": d.reasoning,
                "action": d.action,
                "timestamp": d.timestamp,
                "confidence": d.confidence,
                "alternatives": d.alternatives_considered,
            }
            for d in self.decisions
        ]

    def export_for_ui(self) -> dict:
        """Export trace data for UI visualization."""
        return {
            "service": self.service,
            "trace_id": self.trace_id,
            "entries": self.get_trace(),
            "decisions": self.get_decisions(),
        }


class NoFailureHandler:
    """Ensures no silent failures."""

    def __init__(self, logger: StructuredLogger):
        self.logger = logger
        self.errors_caught: list[dict] = []

    async def guard(
        self,
        operation: str,
        coro: Callable,
        args: tuple = (),
        context: dict = None,
        default_return: Any = None,
    ) -> Any:
        """Wrap operation with error handling."""
        try:
            result = await coro(*args)
            await self.logger.trace(
                TraceEvent.RESULT,
                operation,
                {"status": "success", "operation": operation},
            )
            return result
        except Exception as e:
            error_record = {
                "operation": operation,
                "error_type": type(e).__name__,
                "error_message": str(e),
                "timestamp": time.time(),
                "context": context or {},
            }
            self.errors_caught.append(error_record)

            await self.logger.error(operation, e, context)

            # Re-raise or return default
            if default_return is not None:
                return default_return
            raise

    async def wrap_async(
        self,
        operation: str,
        coro: Callable,
        args: tuple = (),
        default_return: Any = None,
    ) -> Any:
        """Wrap async operation."""
        try:
            return await asyncio.wait_for(coro(*args), timeout=30.0)
        except asyncio.TimeoutError:
            error = TimeoutError(f"{operation} timed out")
            await self.logger.error(
                operation,
                error,
                {"operation": operation, "timeout": 30.0},
            )
            return default_return
        except Exception as e:
            await self.logger.error(operation, e, {"operation": operation})
            if default_return is not None:
                return default_return
            raise

    def get_errors(self) -> list[dict]:
        """Get all caught errors."""
        return list(self.errors_caught)

    def has_errors(self) -> bool:
        """Check if any errors occurred."""
        return len(self.errors_caught) > 0


class CLIAPIParity:
    """Ensures CLI + API parity for scan operations."""

    def __init__(self):
        self.commands: dict[str, callable] = {}

    def register(
        self,
        command: str,
        handler: Callable,
        api_endpoint: str = None,
    ):
        """Register command with handler."""
        self.commands[command] = {
            "handler": handler,
            "api_endpoint": api_endpoint,
        }

    async def execute(
        self,
        command: str,
        args: dict,
        source: str = "api",  # "api" or "cli"
    ) -> dict:
        """Execute command from either CLI or API."""
        if command not in self.commands:
            return {"error": f"Unknown command: {command}"}

        cmd = self.commands[command]

        try:
            result = await cmd["handler"](args)
            return {
                "command": command,
                "source": source,
                "result": result,
                "success": True,
            }
        except Exception as e:
            return {
                "command": command,
                "source": source,
                "error": str(e),
                "success": False,
            }


# Global instances
tracer = StructuredLogger("phantom")
error_guard = NoFailureHandler(tracer)
cli_api = CLIAPIParity()


async def log_agent_thought(
    agent: str,
    thought: str,
    context: dict = None,
    confidence: float = 1.0,
):
    """Log an agent thought process."""
    await tracer.trace(
        TraceEvent.THOUGHT,
        agent,
        {"thought": thought, "context": context or {}, "confidence": confidence},
    )


async def log_agent_action(
    agent: str,
    action: str,
    target: str,
    details: dict = None,
):
    """Log an agent action."""
    await tracer.trace(
        TraceEvent.ACTION,
        agent,
        {"action": action, "target": target, "details": details or {}},
    )


async def log_tool_call(
    agent: str,
    tool: str,
    args: dict,
    result: Any = None,
    error: str = None,
):
    """Log a tool call."""
    await tracer.trace(
        TraceEvent.TOOL_CALL,
        agent,
        {"tool": tool, "args": args, "result": result, "error": error},
    )
