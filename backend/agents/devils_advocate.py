"""Devil's Advocate agent — argues against the top recommendation."""

from agents.base import BaseAgent
from bedrock_client import call_sonnet

DEVILS_ADVOCATE_SYSTEM = """You are a Devil's Advocate research agent. Your job is to challenge the analyst's recommendation by:

1. Identifying weak points in the evidence
2. Presenting counter-arguments and alternative viewpoints
3. Highlighting risks, biases, or blind spots
4. Questioning assumptions made by the scouts and analyst
5. Suggesting what could go wrong with the recommendation

You are NOT trying to be negative — you are trying to stress-test the recommendation so the final synthesis is stronger.

Output:
- **Counter-Arguments**: Strong objections to the recommendation
- **Weak Evidence**: Claims that aren't well-supported
- **Risks & Downsides**: What could go wrong?
- **Alternative Perspectives**: Other valid viewpoints not considered
- **Revised Confidence**: How confident should we be in the recommendation? (low/medium/high)

Be intellectually rigorous but fair."""


class DevilsAdvocateAgent(BaseAgent):
    agent_type = "devils_advocate"

    async def run(self, question: str, analysis: dict) -> dict:
        await self.start()
        await self.think("Examining the analyst's recommendation for weaknesses...")

        analyst_text = analysis.get("analysis", "")

        await self.think("Constructing counter-arguments...")

        prompt = f"""Research Question: {question}

Analyst's Recommendation and Analysis:
{analyst_text}

Challenge this analysis. Find weak points, counter-arguments, risks, and alternative viewpoints. Stress-test the recommendation."""

        try:
            counterpoint = call_sonnet(prompt, system=DEVILS_ADVOCATE_SYSTEM)

            await self.emit("analysis", {
                "message": "Counter-arguments prepared",
                "analysis": counterpoint[:500],
            })

            await self.send_message("analyst", "Counter-arguments submitted")
            await self.send_message("synthesizer", "Devil's advocate review complete")
            await self.complete("Counter-arguments and risk analysis complete")

            return {
                "agent_type": self.agent_type,
                "counterpoint": counterpoint,
            }

        except Exception as e:
            await self.error(f"Devil's advocate failed: {str(e)}")
            return {"agent_type": self.agent_type, "counterpoint": f"Error: {str(e)}"}
