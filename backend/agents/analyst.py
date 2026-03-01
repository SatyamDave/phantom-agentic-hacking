"""Analyst agent — compares all scout findings and identifies patterns."""

from agents.base import BaseAgent
from bedrock_client import call_sonnet

ANALYST_SYSTEM = """You are a research analyst agent. You receive findings from multiple scout agents who searched different sources (web, news, social media, academic).

Your job is to:
1. Cross-reference findings across all sources
2. Identify patterns, consensus, and contradictions
3. Assess the strength of evidence for each claim
4. Highlight the most important insights
5. Flag any gaps in the research

Output a structured analysis with:
- **Key Patterns**: What do multiple sources agree on?
- **Contradictions**: Where do sources disagree?
- **Strongest Evidence**: Claims backed by the best sources
- **Knowledge Gaps**: What couldn't we find?
- **Top Recommendation**: Based on the evidence, what's the best answer?

Be rigorous and evidence-based. Cite which scout source supports each claim."""


class AnalystAgent(BaseAgent):
    agent_type = "analyst"

    async def run(self, question: str, scout_results: list[dict]) -> dict:
        await self.start()
        await self.think("Comparing findings across all scout reports...")

        await self.send_message("synthesizer", "Beginning cross-source analysis")

        # Format scout results
        scout_text = ""
        for result in scout_results:
            source = result.get("source", "Unknown")
            summary = result.get("summary", "No findings")
            sources_count = result.get("sources_scraped", 0)
            scout_text += f"\n\n## {source} Scout ({sources_count} sources scraped)\n{summary}"

        await self.think(f"Analyzing findings from {len(scout_results)} scouts...")

        prompt = f"""Research Question: {question}

Scout Findings:
{scout_text}

Analyze all scout findings. Identify patterns, contradictions, and the strongest evidence. Provide your top recommendation."""

        try:
            analysis = call_sonnet(prompt, system=ANALYST_SYSTEM)

            await self.emit("analysis", {
                "message": "Cross-source analysis complete",
                "analysis": analysis[:500],
            })

            await self.send_message("devils_advocate", "Analysis ready for review")
            await self.complete("Analysis complete — identified patterns across all sources")

            return {
                "agent_type": self.agent_type,
                "analysis": analysis,
                "scouts_analyzed": len(scout_results),
            }

        except Exception as e:
            await self.error(f"Analysis failed: {str(e)}")
            return {"agent_type": self.agent_type, "analysis": f"Error: {str(e)}", "scouts_analyzed": 0}
