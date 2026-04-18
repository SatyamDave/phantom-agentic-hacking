"""Async Worker Orchestration with Queue Management.

Provides:
- Task queue-based analyzer orchestration
- Adaptive timeouts and early stopping
- Endpoint caching across scans
"""

import asyncio
import time
import hashlib
import json
from dataclasses import dataclass, field
from typing import Optional, Callable, Any
from enum import Enum
from collections import deque


class TaskPriority(Enum):
    CRITICAL = 1
    HIGH = 2
    MEDIUM = 3
    LOW = 4


@dataclass
class AnalysisTask:
    """Represents a vulnerability analysis task."""

    task_id: str
    analyzer: str
    endpoint: str
    method: str
    payload: str
    priority: TaskPriority = TaskPriority.MEDIUM
    timeout: float = 30.0
    created_at: float = field(default_factory=time.time)
    attempts: int = 0
    max_attempts: int = 3
    context: dict = field(default_factory=dict)


@dataclass
class TaskResult:
    """Result of an analysis task."""

    task_id: str
    success: bool
    vuln_found: bool = False
    evidence: dict = field(default_factory=dict)
    error: Optional[str] = None
    duration_ms: float = 0.0


class TaskQueue:
    """Priority queue for analysis tasks."""

    def __init__(self, max_size: int = 1000):
        self.max_size = max_size
        self.queue: asyncio.PriorityQueue = asyncio.PriorityQueue(maxsize=max_size)
        self.pending: set[str] = set()
        self.completed: dict[str, TaskResult] = {}

    async def enqueue(self, task: AnalysisTask):
        """Add task to queue."""
        priority = task.priority.value
        await self.queue.put((priority, task.task_id, task))
        self.pending.add(task.task_id)

    async def dequeue(self, timeout: float = 5.0) -> Optional[AnalysisTask]:
        """Get next task from queue."""
        try:
            _, task_id, task = await asyncio.wait_for(self.queue.get(), timeout=timeout)
            self.pending.discard(task_id)
            return task
        except asyncio.TimeoutError:
            return None

    async def mark_complete(self, task_id: str, result: TaskResult):
        """Mark task as completed."""
        self.completed[task_id] = result
        if task_id in self.pending:
            self.pending.remove(task_id)

    def get_stats(self) -> dict:
        """Get queue statistics."""
        return {
            "pending": len(self.pending),
            "queued": self.queue.qsize(),
            "completed": len(self.completed),
            "success_rate": (
                sum(1 for r in self.completed.values() if r.success)
                / max(len(self.completed), 1)
            ),
        }


class EarlyStopMonitor:
    """Monitors for early termination signals."""

    def __init__(self, timeout: float = 30.0, stop_on_count: int = 5):
        self.timeout = timeout
        self.stop_on_count = stop_on_count
        self.successes: int = 0
        self.failures: int = 0
        self.start_time: float = 0.0

    async def start(self):
        """Start monitoring."""
        self.start_time = time.time()
        self.successes = 0
        self.failures = 0

    async def record_response(self, is_positive: bool) -> bool:
        """Record a response and determine if we should stop early."""
        if is_positive:
            self.successes += 1
        else:
            self.failures += 1

        # Stop if we've found enough vulnerabilities
        if self.successes >= self.stop_on_count:
            return True

        # Stop if we've exceeded timeout
        if time.time() - self.start_time > self.timeout:
            return True

        return False

    def should_continue(self) -> bool:
        """Check if analysis should continue."""
        if self.successes >= self.stop_on_count:
            return False
        if time.time() - self.start_time > self.timeout:
            return False
        return True


class EndpointCache:
    """Caches discovered endpoints across scans."""

    def __init__(self, max_size: int = 5000):
        self.max_size = max_size
        self.cache: dict[str, dict] = {}
        self.hits: int = 0
        self.misses: int = 0

    def _make_key(self, target_url: str, endpoint: str) -> str:
        """Generate cache key."""
        content = f"{target_url}:{endpoint}"
        return hashlib.md5(content.encode()).hexdigest()

    async def get(self, target_url: str, endpoint: str) -> Optional[dict]:
        """Get cached endpoint data."""
        key = self._make_key(target_url, endpoint)
        if key in self.cache:
            self.hits += 1
            entry = self.cache[key]
            entry["last_accessed"] = time.time()
            entry["access_count"] = entry.get("access_count", 0) + 1
            return entry
        self.misses += 1
        return None

    async def set(self, target_url: str, endpoint: str, data: dict):
        """Cache endpoint data."""
        key = self._make_key(target_url, endpoint)
        entry = {
            "endpoint": endpoint,
            "target_url": target_url,
            "data": data,
            "cached_at": time.time(),
            "last_accessed": time.time(),
            "access_count": 1,
        }

        # Evict old entries if cache is full
        if len(self.cache) >= self.max_size:
            oldest_key = min(
                self.cache, key=lambda k: self.cache[k].get("last_accessed", 0)
            )
            del self.cache[oldest_key]

        self.cache[key] = entry

    def get_stats(self) -> dict:
        """Get cache statistics."""
        total = self.hits + self.misses
        hit_rate = self.hits / total if total > 0 else 0.0
        return {
            "size": len(self.cache),
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": round(hit_rate, 3),
        }

    async def get_for_target(self, target_url: str) -> list[dict]:
        """Get all cached endpoints for a target."""
        return [
            entry["data"]
            for entry in self.cache.values()
            if entry.get("target_url") == target_url
        ]


class AsyncWorkerPool:
    """Pool of async workers for parallel analysis."""

    def __init__(self, worker_count: int = 4):
        self.worker_count = worker_count
        self.task_queue = TaskQueue()
        self.running: bool = False
        self.workers: list[asyncio.Task] = []
        self.results: dict[str, TaskResult] = {}

    async def start(self, task_handler: Callable[[AnalysisTask], Any]):
        """Start worker pool."""
        self.running = True

        async def worker(worker_id: int):
            while self.running:
                task = await self.task_queue.dequeue(timeout=1.0)
                if task is None:
                    await asyncio.sleep(0.1)
                    continue

                try:
                    # Execute with timeout and early stopping
                    result = await asyncio.wait_for(
                        task_handler(task),
                        timeout=task.timeout,
                    )
                    await self.task_queue.mark_complete(task.task_id, result)
                    self.results[task.task_id] = result
                except asyncio.TimeoutError:
                    result = TaskResult(
                        task_id=task.task_id,
                        success=False,
                        error="timeout",
                    )
                    await self.task_queue.mark_complete(task.task_id, result)
                    self.results[task.task_id] = result
                except Exception as e:
                    result = TaskResult(
                        task_id=task.task_id,
                        success=False,
                        error=str(e),
                    )
                    await self.task_queue.mark_complete(task.task_id, result)
                    self.results[task.task_id] = result

        # Start workers
        self.workers = [
            asyncio.create_task(worker(i)) for i in range(self.worker_count)
        ]

    async def stop(self):
        """Stop worker pool."""
        self.running = False
        for worker in self.workers:
            worker.cancel()
        await asyncio.gather(*self.workers, return_exceptions=True)

    async def submit(self, task: AnalysisTask):
        """Submit a task for processing."""
        await self.task_queue.enqueue(task)

    def get_results(self) -> dict[str, TaskResult]:
        """Get all results."""
        return dict(self.results)


class AdaptiveTimeoutManager:
    """Manages adaptive timeouts based on endpoint characteristics."""

    def __init__(self):
        self.endpoint_timeouts: dict[str, float] = {}
        self.default_timeout = 30.0

    async def get_timeout(self, endpoint: str, method: str = "GET") -> float:
        """Get adaptive timeout for endpoint."""
        key = f"{method}:{endpoint}"
        return self.endpoint_timeouts.get(key, self.default_timeout)

    async def record_response_time(
        self, endpoint: str, method: str, duration_ms: float
    ):
        """Record response time and adjust timeout."""
        key = f"{method}:{endpoint}"
        current = self.endpoint_timeouts.get(key, self.default_timeout)

        # Increase timeout if responses are slow
        if duration_ms > current * 800:
            self.endpoint_timeouts[key] = min(current * 1.5, 120.0)
        # Decrease if fast
        elif duration_ms < current * 200:
            self.endpoint_timeouts[key] = max(current * 0.8, 5.0)

    async def get_stats(self) -> dict:
        """Get timeout statistics."""
        return {
            "endpoints": len(self.endpoint_timeouts),
            "avg_timeout": (
                sum(self.endpoint_timeouts.values())
                / max(len(self.endpoint_timeouts), 1)
            ),
        }


# Global instances
endpoint_cache = EndpointCache()
timeout_manager = AdaptiveTimeoutManager()


async def create_analysis_task(
    analyzer: str,
    endpoint: str,
    method: str,
    payload: str,
    priority: TaskPriority = TaskPriority.MEDIUM,
    context: dict = None,
) -> AnalysisTask:
    """Create an analysis task."""
    task_id = f"{analyzer}-{int(time.time() * 1000)}"
    return AnalysisTask(
        task_id=task_id,
        analyzer=analyzer,
        endpoint=endpoint,
        method=method,
        payload=payload,
        priority=priority,
        context=context or {},
    )


async def create_cached_task(
    analyzer: str,
    endpoint: str,
    target_url: str,
    method: str,
    payload: str,
    cache: EndpointCache,
    priority: TaskPriority = TaskPriority.MEDIUM,
) -> Optional[AnalysisTask]:
    """Create task with caching - skip if recently tested."""
    # Check cache
    cached = await cache.get(target_url, endpoint)
    if cached:
        last_test = cached.get("cached_at", 0)
        # Skip if tested in last 5 minutes
        if time.time() - last_test < 300:
            return None

    return await create_analysis_task(analyzer, endpoint, method, payload, priority)
