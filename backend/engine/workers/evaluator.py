"""Evaluator worker — correlates gatherer reports to uncover trends and inconsistencies."""

from engine.workers.foundation import WorkerBase
from engine.llm_gateway import invoke_deep_model

EVALUATOR_SYSTEM = """You are a research evaluator worker. You receive reports from several gatherer workers that examined distinct channels (web, news, social media, academic).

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

Maintain strict analytical rigor and attribute each claim to its originating gatherer source."""


class EvaluatorWorker(WorkerBase):
    worker_type = "evaluator"

    async def run(self, question: str, gatherer_results: list[dict]) -> dict:
        await self.start()
        await self.think("Cross-referencing data from every gatherer report...")

        await self.send_message("consolidator", "Initiating multi-source correlation")

        # Assemble gatherer reports into text
        reports_text = ""
        for result in gatherer_results:
            source = result.get("source", "Unknown")
            summary = result.get("summary", "No findings")
            sources_count = result.get("sources_scraped", 0)
            reports_text += f"\n\n## {source} Gatherer ({sources_count} sources harvested)\n{summary}"

        await self.think(f"Analyzing findings from {len(gatherer_results)} gatherers...")

        prompt = f"""Research Question: {question}

Gatherer Findings:
{reports_text}

Examine every gatherer report. Detect recurring themes, conflicting data, and the most compelling evidence. Deliver your primary recommendation."""

        try:
            analysis = invoke_deep_model(prompt, system=EVALUATOR_SYSTEM)

            await self.emit("analysis", {
                "message": "Multi-source evaluation finished",
                "analysis": analysis[:500],
            })

            await self.send_message("contrarian", "Analysis prepared for scrutiny")
            await self.complete("Analysis finished — detected patterns spanning all sources")

            return {
                "worker_type": self.worker_type,
                "analysis": analysis,
                "gatherers_analyzed": len(gatherer_results),
            }

        except Exception as e:
            await self.error(f"Evaluation failed: {str(e)}")
            return {"worker_type": self.worker_type, "analysis": f"Error: {str(e)}", "gatherers_analyzed": 0}
