"""Scan environment manager — provisions isolated sandboxes for each scanning session."""

from dataclasses import dataclass
from typing import Optional


@dataclass
class Sandbox:
    id: str
    status: str
    url: Optional[str] = None


class SandboxManager:
    async def create_scan_sandbox(self, scan_id: str) -> Sandbox:
        return Sandbox(id=f"local-{scan_id}", status="running")

    async def destroy_sandbox(self, sandbox_id: str):
        pass


# Singleton
daytona_manager = SandboxManager()
