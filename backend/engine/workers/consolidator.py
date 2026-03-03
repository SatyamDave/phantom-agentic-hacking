"""Consolidator worker — produces the concluding recommendation by merging all viewpoints."""

from engine.workers.foundation import WorkerBase
from engine.llm_gateway import invoke_deep_model

CONSOLIDATOR_SYSTEM = """You are a Research Consolidator worker. You are provided with:
1. Gatherer discoveries collected from varied channels (web, news, social, academic)
2. The evaluator's multi-source analysis and proposed recommendation
3. The contrarian's objections and risk evaluation

Your task is to generate the DEFINITIVE research recommendation that:
- Draws on the most compelling evidence from every gatherer
- Reflects the evaluator's identified patterns
- Directly responds to the contrarian's objections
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


class ConsolidatorWorker(WorkerBase):
    worker_type = "consolidator"

    async def run(self, question: str, analysis: dict, counterpoint: dict) -> dict:
        await self.start()
        await self.think("Integrating all viewpoints into a definitive recommendation...")

        evaluator_text = analysis.get("analysis", "")
        counter_text = counterpoint.get("counterpoint", "")

        await self.think("Balancing supporting evidence with opposing arguments...")

        prompt = f"""Research Question: {question}

## Evaluator's Analysis & Recommendation:
{evaluator_text}

## Contrarian Counter-Arguments:
{counter_text}

Combine every perspective into a unified, well-balanced recommendation. Respond to the objections head-on. Deliver a practical answer to the research question."""

        try:
            recommendation = invoke_deep_model(prompt, system=CONSOLIDATOR_SYSTEM)

            await self.emit("recommendation", {
                "message": "Conclusive recommendation prepared",
                "recommendation": recommendation,
            })

            await self.send_message("orchestrator", "Consolidation process concluded")
            await self.complete("Definitive recommendation dispatched")

            return {
                "worker_type": self.worker_type,
                "recommendation": recommendation,
            }

        except Exception as e:
            await self.error(f"Consolidation failed: {str(e)}")
            return {"worker_type": self.worker_type, "recommendation": f"Error: {str(e)}"}
