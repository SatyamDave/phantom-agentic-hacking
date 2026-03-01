"""Synthesizer agent — final recommendation incorporating all perspectives."""

from agents.base import BaseAgent
from bedrock_client import call_sonnet

SYNTHESIZER_SYSTEM = """You are a Research Synthesizer agent. You receive:
1. Scout findings from multiple sources (web, news, social, academic)
2. An analyst's cross-source analysis and recommendation
3. A devil's advocate's counter-arguments and risk assessment

Your job is to produce the FINAL research recommendation that:
- Incorporates the strongest evidence from all scouts
- Addresses the analyst's key patterns
- Accounts for the devil's advocate's counter-arguments
- Provides a nuanced, actionable recommendation
- Rates overall confidence (low/medium/high)

Output format:
## Executive Summary
(2-3 sentence answer to the research question)

## Key Findings
(Numbered list of the most important discoveries)

## Recommendation
(Detailed, actionable recommendation with reasoning)

## Confidence Level
(low/medium/high with explanation)

## Sources & Evidence
(Brief summary of the evidence base)

## Caveats
(Important limitations and things to watch for)

Be clear, actionable, and honest about uncertainty."""


class SynthesizerAgent(BaseAgent):
    agent_type = "synthesizer"

    async def run(self, question: str, analysis: dict, counterpoint: dict) -> dict:
        await self.start()
        await self.think("Synthesizing all perspectives into final recommendation...")

        analyst_text = analysis.get("analysis", "")
        counter_text = counterpoint.get("counterpoint", "")

        await self.think("Weighing evidence against counter-arguments...")

        prompt = f"""Research Question: {question}

## Analyst's Analysis & Recommendation:
{analyst_text}

## Devil's Advocate Counter-Arguments:
{counter_text}

Synthesize all perspectives into a final, balanced recommendation. Address the counter-arguments directly. Provide an actionable answer to the research question."""

        try:
            recommendation = call_sonnet(prompt, system=SYNTHESIZER_SYSTEM)

            await self.emit("recommendation", {
                "message": "Final recommendation ready",
                "recommendation": recommendation,
            })

            await self.send_message("orchestrator", "Final synthesis complete")
            await self.complete("Final recommendation delivered")

            return {
                "agent_type": self.agent_type,
                "recommendation": recommendation,
            }

        except Exception as e:
            await self.error(f"Synthesis failed: {str(e)}")
            return {"agent_type": self.agent_type, "recommendation": f"Error: {str(e)}"}
