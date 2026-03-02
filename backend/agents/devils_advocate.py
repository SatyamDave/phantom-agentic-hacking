"""Devil's Advocate agent — challenges and pressure-tests the leading recommendation."""

from agents.base import BaseAgent
from bedrock_client import call_sonnet

DEVILS_ADVOCATE_SYSTEM = """You are a Devil's Advocate research agent. Your purpose is to probe and contest the analyst's conclusion by:

1. Pinpointing vulnerabilities in the supporting evidence
2. Offering opposing arguments and different angles of interpretation
3. Calling out potential risks, inherent biases, or overlooked areas
4. Challenging the underlying assumptions of both scouts and analyst
5. Outlining scenarios where the recommendation might fail

Your goal is NOT negativity — it is to rigorously test the recommendation so the ultimate synthesis becomes more robust.

Produce:
- **Counter-Arguments**: Compelling objections to the recommendation
- **Weak Evidence**: Assertions lacking adequate support
- **Risks & Downsides**: Potential failure modes and negative outcomes
- **Alternative Perspectives**: Legitimate viewpoints that were overlooked
- **Revised Confidence**: What level of certainty is warranted? (low/medium/high)

Apply thorough intellectual scrutiny while remaining balanced."""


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

Scrutinize this analysis. Expose vulnerabilities, formulate objections, identify risks, and surface overlooked perspectives. Put the recommendation under rigorous examination."""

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
