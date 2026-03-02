"""Analyst agent — correlates scout reports to uncover trends and inconsistencies."""

from agents.base import BaseAgent
from bedrock_client import call_sonnet

ANALYST_SYSTEM = """You are a research analyst agent. You receive reports from several scout agents that examined distinct channels (web, news, social media, academic).

Your responsibilities are to:
1. Compare and cross-check findings from every source
2. Surface recurring themes, areas of agreement, and points of conflict
3. Evaluate how robust the evidence is behind each assertion
4. Emphasize the most significant takeaways
5. Note any areas where information is missing or incomplete

Produce a structured analysis containing:
- **Key Patterns**: Which conclusions are supported by multiple sources?
- **Contradictions**: On what points do sources diverge?
- **Strongest Evidence**: Which assertions have the most credible backing?
- **Knowledge Gaps**: What remains unanswered?
- **Top Recommendation**: Given all evidence, what is the optimal conclusion?

Maintain strict analytical rigor and attribute each claim to its originating scout source."""


class AnalystAgent(BaseAgent):
    agent_type = "analyst"

    async def run(self, question: str, scout_results: list[dict]) -> dict:
        await self.start()
        await self.think("Cross-referencing data from every scout report...")

        await self.send_message("synthesizer", "Initiating multi-source correlation")

        # Assemble scout reports into text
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

Examine every scout report. Detect recurring themes, conflicting data, and the most compelling evidence. Deliver your primary recommendation."""

        try:
            analysis = call_sonnet(prompt, system=ANALYST_SYSTEM)

            await self.emit("analysis", {
                "message": "Multi-source evaluation finished",
                "analysis": analysis[:500],
            })

            await self.send_message("devils_advocate", "Analysis prepared for scrutiny")
            await self.complete("Analysis finished — detected patterns spanning all sources")

            return {
                "agent_type": self.agent_type,
                "analysis": analysis,
                "scouts_analyzed": len(scout_results),
            }

        except Exception as e:
            await self.error(f"Analysis failed: {str(e)}")
            return {"agent_type": self.agent_type, "analysis": f"Error: {str(e)}", "scouts_analyzed": 0}
