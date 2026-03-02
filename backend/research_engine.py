"""Research engine — coordinates the concurrent multi-agent research pipeline."""

import asyncio
import time
import traceback

from convex_client import emit_agent_event, update_session_record
from bedrock_client import call_haiku
from agents.scout import WebScout, NewsScout, SocialScout, AcademicScout
from agents.analyst import AnalystAgent
from agents.devils_advocate import DevilsAdvocateAgent
from agents.synthesizer import SynthesizerAgent

ORCHESTRATOR_SYSTEM = """You are a research coordinator. When presented with a user's research query, outline your strategy for exploring it. Indicate which channels would yield the most useful information (web, news, social media, academic). Limit your response to 2-3 sentences."""


async def run_research(session_id: str, question: str):
    """Execute the complete end-to-end research workflow."""
    try:
        # Phase 1: Orchestrator formulates the research strategy
        await emit_agent_event(
            session_id=session_id,
            agent_id="orchestrator-main",
            agent_type="orchestrator",
            event_type="agent_started",
            payload={"message": "Orchestrator initialized"},
            timestamp=time.time() * 1000,
        )

        await emit_agent_event(
            session_id=session_id,
            agent_id="orchestrator-main",
            agent_type="orchestrator",
            event_type="thinking",
            payload={"message": f"Evaluating research query: {question[:100]}..."},
            timestamp=time.time() * 1000,
        )

        # Retrieve the orchestrator's investigation plan
        plan = call_haiku(
            f"Research question: {question}\n\nDescribe your research plan.",
            system=ORCHESTRATOR_SYSTEM,
        )

        await emit_agent_event(
            session_id=session_id,
            agent_id="orchestrator-main",
            agent_type="orchestrator",
            event_type="thinking",
            payload={"message": plan[:300]},
            timestamp=time.time() * 1000,
        )

        await emit_agent_event(
            session_id=session_id,
            agent_id="orchestrator-main",
            agent_type="orchestrator",
            event_type="message_to",
            payload={"to": "scouts", "message": "Dispatching 4 scout agents simultaneously"},
            timestamp=time.time() * 1000,
        )

        # Phase 2: Launch all scouts concurrently
        web_scout = WebScout(session_id)
        news_scout = NewsScout(session_id)
        social_scout = SocialScout(session_id)
        academic_scout = AcademicScout(session_id)

        scout_results = await asyncio.gather(
            web_scout.run(question),
            news_scout.run(question),
            social_scout.run(question),
            academic_scout.run(question),
            return_exceptions=True,
        )

        # Remove failed results
        valid_results = []
        for result in scout_results:
            if isinstance(result, Exception):
                print(f"[research] Scout failed: {result}", flush=True)
            else:
                valid_results.append(result)

        await emit_agent_event(
            session_id=session_id,
            agent_id="orchestrator-main",
            agent_type="orchestrator",
            event_type="message_to",
            payload={
                "to": "analyst",
                "message": f"All scouts finished. {len(valid_results)} reports queued for evaluation.",
            },
            timestamp=time.time() * 1000,
        )

        # Phase 3: Analyst cross-references all findings
        analyst = AnalystAgent(session_id)
        analysis = await analyst.run(question, valid_results)

        # Phase 4: Devil's advocate contests the conclusions
        devils_advocate = DevilsAdvocateAgent(session_id)
        counterpoint = await devils_advocate.run(question, analysis)

        # Phase 5: Synthesizer generates the definitive recommendation
        synthesizer = SynthesizerAgent(session_id)
        recommendation = await synthesizer.run(question, analysis, counterpoint)

        # Finalize
        await emit_agent_event(
            session_id=session_id,
            agent_id="orchestrator-main",
            agent_type="orchestrator",
            event_type="agent_complete",
            payload={"message": "Research finished. Definitive recommendation produced."},
            timestamp=time.time() * 1000,
        )

        await update_session_record(session_id, status="complete")

        return {
            "scout_results": valid_results,
            "analysis": analysis,
            "counterpoint": counterpoint,
            "recommendation": recommendation,
        }

    except Exception as e:
        print(f"[research] Session {session_id} failed: {e}", flush=True)
        traceback.print_exc()

        await emit_agent_event(
            session_id=session_id,
            agent_id="orchestrator-main",
            agent_type="orchestrator",
            event_type="error",
            payload={"message": f"Research failed: {str(e)}"},
            timestamp=time.time() * 1000,
        )

        await update_session_record(session_id, status="failed")
        raise
