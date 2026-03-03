"""Web harvesting utilities using httpx + BeautifulSoup."""

import asyncio
import random
import httpx
from bs4 import BeautifulSoup
from urllib.parse import quote_plus

BROWSER_SIGNATURES = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
]

_http_handle: httpx.AsyncClient | None = None


def _get_http_handle() -> httpx.AsyncClient:
    global _http_handle
    if _http_handle is None or _http_handle.is_closed:
        _http_handle = httpx.AsyncClient(
            timeout=15,
            follow_redirects=True,
            headers={"User-Agent": random.choice(BROWSER_SIGNATURES)},
        )
    return _http_handle


async def harvest_url(url: str, max_chars: int = 8000) -> dict:
    """Fetch a URL and return cleaned text content."""
    try:
        resp = await _get_http_handle().get(url)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.text, "lxml")

        # Strip non-content elements
        for tag in soup(["script", "style", "nav", "footer", "header", "aside"]):
            tag.decompose()

        text = soup.get_text(separator="\n", strip=True)
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        content = "\n".join(lines)[:max_chars]

        title = soup.title.string.strip() if soup.title and soup.title.string else url

        return {"url": url, "title": title, "content": content, "error": None}
    except Exception as e:
        return {"url": url, "title": url, "content": "", "error": str(e)}


async def query_google(query: str, num_results: int = 5) -> list[dict]:
    """Query Google and return top results with snippets."""
    results = []
    try:
        url = f"https://www.google.com/search?q={quote_plus(query)}&num={num_results}"
        resp = await _get_http_handle().get(url)
        soup = BeautifulSoup(resp.text, "lxml")

        for g in soup.select("div.g")[:num_results]:
            link = g.select_one("a")
            snippet_el = g.select_one("div.VwiC3b") or g.select_one("span.st")
            if link and link.get("href"):
                href = link["href"]
                if href.startswith("/url?q="):
                    href = href.split("/url?q=")[1].split("&")[0]
                title = link.get_text(strip=True)
                snippet = snippet_el.get_text(strip=True) if snippet_el else ""
                results.append({"url": href, "title": title, "snippet": snippet})
    except Exception as e:
        print(f"[harvester] Google query error: {e}", flush=True)

    return results


async def query_hackernews(query: str, num_results: int = 5) -> list[dict]:
    """Query Hacker News via Algolia API."""
    results = []
    try:
        url = f"https://hn.algolia.com/api/v1/search?query={quote_plus(query)}&tags=story&hitsPerPage={num_results}"
        resp = await _get_http_handle().get(url)
        data = resp.json()
        for hit in data.get("hits", [])[:num_results]:
            results.append({
                "url": hit.get("url") or f"https://news.ycombinator.com/item?id={hit['objectID']}",
                "title": hit.get("title", ""),
                "snippet": f"{hit.get('points', 0)} points, {hit.get('num_comments', 0)} comments",
                "source": "hackernews",
            })
    except Exception as e:
        print(f"[harvester] HN query error: {e}", flush=True)

    return results


async def query_reddit(query: str, num_results: int = 5) -> list[dict]:
    """Query Reddit via JSON API."""
    results = []
    try:
        url = f"https://www.reddit.com/search.json?q={quote_plus(query)}&limit={num_results}&sort=relevance"
        headers = {"User-Agent": "Parallel Research Bot 1.0"}
        resp = await _get_http_handle().get(url, headers=headers)
        data = resp.json()
        for post in data.get("data", {}).get("children", [])[:num_results]:
            d = post["data"]
            results.append({
                "url": f"https://reddit.com{d.get('permalink', '')}",
                "title": d.get("title", ""),
                "snippet": (d.get("selftext", "") or "")[:200],
                "source": "reddit",
                "subreddit": d.get("subreddit", ""),
                "score": d.get("score", 0),
            })
    except Exception as e:
        print(f"[harvester] Reddit query error: {e}", flush=True)

    return results
