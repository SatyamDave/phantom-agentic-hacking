"""Contrarian worker — challenges and pressure-tests the leading recommendation."""

from engine.workers.foundation import WorkerBase
from engine.llm_gateway import invoke_deep_model

CONTRARIAN_SYSTEM = """You are a Contrarian research worker. Your purpose is to probe and contest the evaluator's conclusion by:

1. Pinpointing vulnerabilities in the supporting evidence
2. Offering opposing arguments and different angles of interpretation
3. Calling out potential risks, inherent biases, or overlooked areas
4. Challenging the underlying assumptions of both gatherers and evaluator
5. Outlining scenarios where the recommendation might fail

Your goal is NOT negativity — it is to rigorously test the recommendation so the ultimate synthesis becomes more robust.

Produce:
- **Counter-Arguments**: Compelling objections to the recommendation
- **Weak Evidence**: Assertions lacking adequate support
- **Risks & Downsides**: Potential failure modes and negative outcomes
- **Alternative Perspectives**: Legitimate viewpoints that were overlooked
- **Revised Confidence**: What level of certainty is warranted? (low/medium/high)

Apply thorough intellectual scrutiny while remaining balanced."""


class ContrarianWorker(WorkerBase):
    worker_type = "contrarian"

    async def run(self, question: str, analysis: dict) -> dict:
        await self.start()
        await self.think("Probing the evaluator's recommendation for weaknesses...")

        evaluator_text = analysis.get("analysis", "")

        await self.think("Formulating opposing viewpoints...")

        prompt = f"""Research Question: {question}

Evaluator's Recommendation and Analysis:
{evaluator_text}

Scrutinize this analysis. Expose weaknesses, formulate objections, identify risks, and surface overlooked perspectives. Put the recommendation under rigorous examination."""

        try:
            counterpoint = invoke_deep_model(prompt, system=CONTRARIAN_SYSTEM)

            await self.emit("analysis", {
                "message": "Opposing arguments assembled",
                "analysis": counterpoint[:500],
            })

            await self.send_message("evaluator", "Objections have been filed")
            await self.send_message("consolidator", "Contrarian evaluation done")
            await self.complete("Objections and risk assessment finalized")

            return {
                "worker_type": self.worker_type,
                "counterpoint": counterpoint,
            }

        except Exception as e:
            await self.error(f"Contrarian review failed: {str(e)}")
            return {"worker_type": self.worker_type, "counterpoint": f"Error: {str(e)}"}
