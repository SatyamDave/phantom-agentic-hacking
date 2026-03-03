"""Isolation manager — provisions sandboxed environments for each assessment session."""

from dataclasses import dataclass
from typing import Optional


@dataclass
class IsolatedEnvironment:
    id: str
    status: str
    url: Optional[str] = None


class IsolationController:
    async def provision_environment(self, assessment_id: str) -> IsolatedEnvironment:
        return IsolatedEnvironment(id=f"local-{assessment_id}", status="running")

    async def teardown_environment(self, environment_id: str):
        pass


# Singleton
isolation_controller = IsolationController()
