"""Gatherer workers — dispatch parallel web harvesters and condense results using the fast LLM."""

import asyncio
from engine.workers.foundation import WorkerBase
from engine.llm_gateway import invoke_fast_model
from engine.web_harvester import harvest_url, query_google, query_hackernews, query_reddit

GATHERER_SYSTEM = """You are an information-gathering worker. Your purpose is to examine collected web content and pull out the most important discoveries related to the research query.

Produce a brief summary containing:
- 3-5 primary discoveries (as bullet points)
- An evaluation of source reliability (high/medium/low)
- Any significant data points, metrics, or authoritative viewpoints
- A relevance rating (1-10) relative to the research query

Stick to verifiable facts and reference particular assertions from the source material."""


class GathererWorker(WorkerBase):
    """Core gatherer implementation that retrieves and distills information from sources."""

    worker_type: str = "gatherer_web"
    source_name: str = "Web"

    async def run(self, question: str) -> dict:
        await self.start()
        await self.think(f"Searching {self.source_name} sources for: {question}")

        try:
            search_results = await self._search(question)
            await self.emit("source_scraped", {
                "message": f"Found {len(search_results)} {self.source_name} results",
                "count": len(search_results),
            })

            if not search_results:
                await self.complete(f"No {self.source_name} results found")
                return {"source": self.source_name, "findings": [], "summary": "No results found"}

            # Fetch content from highest-ranked results
            scraped = []
            for result in search_results[:3]:
                url = result.get("url", "")
                if not url or not url.startswith("http"):
                    continue
                await self.think(f"Reading: {result.get('title', url)[:60]}...")
                content = await harvest_url(url)
                if content["content"]:
                    scraped.append(content)
                    await self.emit("source_scraped", {
                        "message": f"Harvested: {content['title'][:60]}",
                        "url": url,
                        "title": content["title"],
                    })

            if not scraped:
                # Use search result excerpts as a fallback
                snippet_text = "\n".join(
                    f"- {r.get('title', '')}: {r.get('snippet', '')}"
                    for r in search_results
                )
                scraped = [{"title": "Search Results", "content": snippet_text, "url": "search"}]

            # Generate summary via fast model
            await self.think(f"Analyzing {len(scraped)} {self.source_name} sources...")
            combined = "\n\n---\n\n".join(
                f"Source: {s['title']}\nURL: {s['url']}\n\n{s['content']}"
                for s in scraped
            )

            prompt = f"""Research Question: {question}

Sources from {self.source_name}:

{combined}

Review these sources and pull out discoveries pertinent to the research query."""

            summary = invoke_fast_model(prompt, system=GATHERER_SYSTEM)

            findings = {
                "source": self.source_name,
                "worker_type": self.worker_type,
                "sources_scraped": len(scraped),
                "search_results": [
                    {"title": r.get("title", ""), "url": r.get("url", "")}
                    for r in search_results[:5]
                ],
                "summary": summary,
            }

            await self.emit("finding", {
                "message": f"{self.source_name} analysis complete",
                "summary": summary[:300],
                "sources_count": len(scraped),
            })
            await self.complete(f"Analyzed {len(scraped)} {self.source_name} sources")
            return findings

        except Exception as e:
            await self.error(f"{self.source_name} gatherer failed: {str(e)}")
            return {"source": self.source_name, "findings": [], "summary": f"Error: {str(e)}"}

    async def _search(self, query: str) -> list[dict]:
        return await query_google(query)


class WebGatherer(GathererWorker):
    worker_type = "gatherer_web"
    source_name = "Web"

    async def _search(self, query: str) -> list[dict]:
        return await query_google(query)


class NewsGatherer(GathererWorker):
    worker_type = "gatherer_news"
    source_name = "News"

    async def _search(self, query: str) -> list[dict]:
        return await query_google(f"{query} latest news 2025 2026")


class SocialGatherer(GathererWorker):
    worker_type = "gatherer_social"
    source_name = "Social"

    async def _search(self, query: str) -> list[dict]:
        hn_results = await query_hackernews(query, num_results=3)
        reddit_results = await query_reddit(query, num_results=3)
        return hn_results + reddit_results


class AcademicGatherer(GathererWorker):
    worker_type = "gatherer_academic"
    source_name = "Academic"

    async def _search(self, query: str) -> list[dict]:
        return await query_google(f"{query} research paper analysis expert blog")
