"""Research engine — orchestrates the parallel research swarm."""

import asyncio
import time
import traceback

from convex_client import emit_agent_event, update_session_record
from bedrock_client import call_haiku
from agents.scout import WebScout, NewsScout, SocialScout, AcademicScout
from agents.analyst import AnalystAgent
from agents.devils_advocate import DevilsAdvocateAgent
from agents.synthesizer import SynthesizerAgent

ORCHESTRATOR_SYSTEM = """You are a research orchestrator. Given a user's research question, briefly describe your plan for investigating it. Mention which sources would be most valuable (web, news, social media, academic). Keep it to 2-3 sentences."""


async def run_research(session_id: str, question: str):
    """Run the full research pipeline."""
    try:
        # Phase 1: Orchestrator plans the research
        await emit_agent_event(
            session_id=session_id,
            agent_id="orchestrator-main",
            agent_type="orchestrator",
            event_type="agent_started",
            payload={"message": "Orchestrator activated"},
            timestamp=time.time() * 1000,
        )

        await emit_agent_event(
            session_id=session_id,
            agent_id="orchestrator-main",
            agent_type="orchestrator",
            event_type="thinking",
            payload={"message": f"Analyzing research question: {question[:100]}..."},
            timestamp=time.time() * 1000,
        )

        # Get orchestrator's plan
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
            payload={"to": "scouts", "message": "Deploying 4 scout agents in parallel"},
            timestamp=time.time() * 1000,
        )

        # Phase 2: Fan out scouts in parallel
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

        # Filter out exceptions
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
                "message": f"All scouts complete. {len(valid_results)} reports ready for analysis.",
            },
            timestamp=time.time() * 1000,
        )

        # Phase 3: Analyst compares findings
        analyst = AnalystAgent(session_id)
        analysis = await analyst.run(question, valid_results)

        # Phase 4: Devil's advocate argues against
        devils_advocate = DevilsAdvocateAgent(session_id)
        counterpoint = await devils_advocate.run(question, analysis)

        # Phase 5: Synthesizer produces final recommendation
        synthesizer = SynthesizerAgent(session_id)
        recommendation = await synthesizer.run(question, analysis, counterpoint)

        # Complete
        await emit_agent_event(
            session_id=session_id,
            agent_id="orchestrator-main",
            agent_type="orchestrator",
            event_type="agent_complete",
            payload={"message": "Research complete. Final recommendation delivered."},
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
