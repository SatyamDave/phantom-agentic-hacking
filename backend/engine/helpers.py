"""Shared utility helpers — JSON extraction, resilient HTTP requests, connection pooling, and scoring constants."""

import json
import re
import asyncio
import httpx


def _extract_json(text: str) -> dict | None:
    """Parse out the first well-formed JSON object from a string, even when multiple JSON fragments are present."""
    depth = 0
    start = None
    for i, ch in enumerate(text):
        if ch == '{':
            if depth == 0:
                start = i
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0 and start is not None:
                candidate = text[start:i + 1]
                try:
                    return json.loads(candidate)
                except json.JSONDecodeError:
                    cleaned = re.sub(r'[\x00-\x1f\x7f]', ' ', candidate)
                    try:
                        return json.loads(cleaned)
                    except json.JSONDecodeError:
                        start = None
                        continue
    return None


def _extract_json_array(text: str) -> list | None:
    """Parse out the first well-formed JSON array from a string."""
    depth = 0
    start = None
    for i, ch in enumerate(text):
        if ch == '[':
            if depth == 0:
                start = i
            depth += 1
        elif ch == ']':
            depth -= 1
            if depth == 0 and start is not None:
                candidate = text[start:i + 1]
                try:
                    result = json.loads(candidate)
                    if isinstance(result, list):
                        return result
                except json.JSONDecodeError:
                    cleaned = re.sub(r'[\x00-\x1f\x7f]', ' ', candidate)
                    try:
                        result = json.loads(cleaned)
                        if isinstance(result, list):
                            return result
                    except json.JSONDecodeError:
                        start = None
                        continue
    return None


# ---------------------------------------------------------------------------
# Shared connection pool for all HTTP testing
# ---------------------------------------------------------------------------

_shared_pool: httpx.AsyncClient | None = None


def get_shared_http_client() -> httpx.AsyncClient:
    """Return a long-lived connection-pooled HTTP client for assessment requests.

    Reuses TCP connections across analyzers to reduce overhead and avoid
    port exhaustion under heavy concurrent testing.
    """
    global _shared_pool
    if _shared_pool is None or _shared_pool.is_closed:
        _shared_pool = httpx.AsyncClient(
            follow_redirects=True,
            timeout=httpx.Timeout(connect=8, read=15, write=10, pool=5),
            limits=httpx.Limits(max_connections=80, max_keepalive_connections=30),
            headers={"User-Agent": "Mozilla/5.0 (compatible; Phantom/2.0)"},
            verify=False,
        )
    return _shared_pool


async def close_shared_http_client():
    """Gracefully shut down the shared HTTP pool (call at assessment end)."""
    global _shared_pool
    if _shared_pool and not _shared_pool.is_closed:
        await _shared_pool.aclose()
        _shared_pool = None


# ---------------------------------------------------------------------------
# Resilient HTTP request with retry, backoff, and WAF-aware handling
# ---------------------------------------------------------------------------

_RETRYABLE_STATUS = {429, 502, 503, 504}


async def _resilient_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    max_retries: int = 3,
    **kwargs,
) -> httpx.Response | None:
    """Send an HTTP request with automatic retries for transient errors.

    Handles 429/502/503/504, connection errors, and timeouts with exponential backoff.
    """
    kwargs.setdefault("timeout", 12)
    last_error = None

    for attempt in range(max_retries + 1):
        try:
            resp = await client.request(method, url, **kwargs)

            if resp.status_code in _RETRYABLE_STATUS and attempt < max_retries:
                if resp.status_code == 429:
                    retry_after = float(resp.headers.get("retry-after", "2"))
                    wait = min(retry_after, 8)
                else:
                    wait = 1.5 ** attempt
                await asyncio.sleep(wait)
                continue

            return resp

        except (httpx.ConnectError, httpx.ReadTimeout, httpx.ConnectTimeout, httpx.PoolTimeout) as e:
            last_error = e
            if attempt < max_retries:
                await asyncio.sleep(1.5 ** attempt)
                continue
            return None

        except httpx.RemoteProtocolError as e:
            last_error = e
            if attempt < max_retries:
                await asyncio.sleep(1)
                continue
            return None

        except Exception:
            return None

    return None


IMPACT_MULTIPLIERS = {"critical": 20, "high": 10, "medium": 5, "low": 2}
