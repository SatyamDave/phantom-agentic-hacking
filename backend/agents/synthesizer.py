"""Synthesizer agent — produces the concluding recommendation by merging all viewpoints."""

from agents.base import BaseAgent
from bedrock_client import call_sonnet

SYNTHESIZER_SYSTEM = """You are a Research Synthesizer agent. You are provided with:
1. Scout discoveries gathered from varied channels (web, news, social, academic)
2. The analyst's multi-source evaluation and proposed recommendation
3. The devil's advocate's objections and risk evaluation

Your task is to generate the DEFINITIVE research recommendation that:
- Draws on the most compelling evidence from every scout
- Reflects the analyst's identified patterns
- Directly responds to the devil's advocate's objections
- Delivers a well-rounded, practical recommendation
- Assigns an overall confidence rating (low/medium/high)

Required output structure:
## Executive Summary
(2-3 sentence response to the research question)

## Key Findings
(Numbered list of the most significant discoveries)

## Recommendation
(Thorough, practical recommendation with supporting rationale)

## Confidence Level
(low/medium/high with justification)

## Sources & Evidence
(Concise overview of the evidence foundation)

## Caveats
(Critical limitations and considerations to keep in mind)

Be direct, practical, and transparent about any remaining uncertainty."""


class SynthesizerAgent(BaseAgent):
    agent_type = "synthesizer"

    async def run(self, question: str, analysis: dict, counterpoint: dict) -> dict:
        await self.start()
        await self.think("Integrating all viewpoints into a definitive recommendation...")

        analyst_text = analysis.get("analysis", "")
        counter_text = counterpoint.get("counterpoint", "")

        await self.think("Balancing supporting evidence with opposing arguments...")

        prompt = f"""Research Question: {question}

## Analyst's Analysis & Recommendation:
{analyst_text}

## Devil's Advocate Counter-Arguments:
{counter_text}

Combine every perspective into a unified, well-balanced recommendation. Respond to the objections head-on. Deliver a practical answer to the research question."""

        try:
            recommendation = call_sonnet(prompt, system=SYNTHESIZER_SYSTEM)

            await self.emit("recommendation", {
                "message": "Conclusive recommendation prepared",
                "recommendation": recommendation,
            })

            await self.send_message("orchestrator", "Synthesis process concluded")
            await self.complete("Definitive recommendation dispatched")

            return {
                "agent_type": self.agent_type,
                "recommendation": recommendation,
            }

        except Exception as e:
            await self.error(f"Synthesis failed: {str(e)}")
            return {"agent_type": self.agent_type, "recommendation": f"Error: {str(e)}"}
