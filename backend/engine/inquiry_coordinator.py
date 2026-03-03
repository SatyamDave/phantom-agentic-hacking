"""Inquiry coordinator — coordinates the concurrent multi-agent inquiry pipeline."""

import asyncio
import time
import traceback

from engine.realtime_publisher import emit_worker_event, update_inquiry_record
from engine.llm_gateway import invoke_fast_model
from engine.workers.gatherer import WebGatherer, NewsGatherer, SocialGatherer, AcademicGatherer
from engine.workers.evaluator import EvaluatorWorker
from engine.workers.contrarian import ContrarianWorker
from engine.workers.consolidator import ConsolidatorWorker

ORCHESTRATOR_SYSTEM = """You are a research coordinator. When presented with a user's research query, outline your strategy for exploring it. Indicate which channels would yield the most useful information (web, news, social media, academic). Limit your response to 2-3 sentences."""


async def run_inquiry(inquiry_id: str, question: str):
    """Execute the complete end-to-end inquiry workflow."""
    try:
        # Phase 1: Orchestrator formulates the research strategy
        await emit_worker_event(
            inquiry_id=inquiry_id,
            worker_id="orchestrator-main",
            worker_type="orchestrator",
            event_type="agent_started",
            payload={"message": "Orchestrator initialized"},
            timestamp=time.time() * 1000,
        )

        await emit_worker_event(
            inquiry_id=inquiry_id,
            worker_id="orchestrator-main",
            worker_type="orchestrator",
            event_type="thinking",
            payload={"message": f"Evaluating research query: {question[:100]}..."},
            timestamp=time.time() * 1000,
        )

        # Retrieve the orchestrator's investigation plan
        plan = invoke_fast_model(
            f"Research question: {question}\n\nDescribe your research plan.",
            system=ORCHESTRATOR_SYSTEM,
        )

        await emit_worker_event(
            inquiry_id=inquiry_id,
            worker_id="orchestrator-main",
            worker_type="orchestrator",
            event_type="thinking",
            payload={"message": plan[:300]},
            timestamp=time.time() * 1000,
        )

        await emit_worker_event(
            inquiry_id=inquiry_id,
            worker_id="orchestrator-main",
            worker_type="orchestrator",
            event_type="message_to",
            payload={"to": "gatherers", "message": "Dispatching 4 gatherer agents simultaneously"},
            timestamp=time.time() * 1000,
        )

        # Phase 2: Launch all gatherers concurrently
        web_gatherer = WebGatherer(inquiry_id)
        news_gatherer = NewsGatherer(inquiry_id)
        social_gatherer = SocialGatherer(inquiry_id)
        academic_gatherer = AcademicGatherer(inquiry_id)

        gatherer_results = await asyncio.gather(
            web_gatherer.run(question),
            news_gatherer.run(question),
            social_gatherer.run(question),
            academic_gatherer.run(question),
            return_exceptions=True,
        )

        # Remove failed results
        valid_results = []
        for result in gatherer_results:
            if isinstance(result, Exception):
                print(f"[inquiry] Gatherer failed: {result}", flush=True)
            else:
                valid_results.append(result)

        await emit_worker_event(
            inquiry_id=inquiry_id,
            worker_id="orchestrator-main",
            worker_type="orchestrator",
            event_type="message_to",
            payload={
                "to": "evaluator",
                "message": f"All gatherers finished. {len(valid_results)} reports queued for evaluation.",
            },
            timestamp=time.time() * 1000,
        )

        # Phase 3: Evaluator cross-references all findings
        evaluator = EvaluatorWorker(inquiry_id)
        analysis = await evaluator.run(question, valid_results)

        # Phase 4: Contrarian contests the conclusions
        contrarian = ContrarianWorker(inquiry_id)
        counterpoint = await contrarian.run(question, analysis)

        # Phase 5: Consolidator generates the definitive recommendation
        consolidator = ConsolidatorWorker(inquiry_id)
        recommendation = await consolidator.run(question, analysis, counterpoint)

        # Finalize
        await emit_worker_event(
            inquiry_id=inquiry_id,
            worker_id="orchestrator-main",
            worker_type="orchestrator",
            event_type="agent_complete",
            payload={"message": "Research finished. Definitive recommendation produced."},
            timestamp=time.time() * 1000,
        )

        await update_inquiry_record(inquiry_id, status="complete")

        return {
            "gatherer_results": valid_results,
            "analysis": analysis,
            "counterpoint": counterpoint,
            "recommendation": recommendation,
        }

    except Exception as e:
        print(f"[inquiry] Session {inquiry_id} failed: {e}", flush=True)
        traceback.print_exc()

        await emit_worker_event(
            inquiry_id=inquiry_id,
            worker_id="orchestrator-main",
            worker_type="orchestrator",
            event_type="error",
            payload={"message": f"Research failed: {str(e)}"},
            timestamp=time.time() * 1000,
        )

        await update_inquiry_record(inquiry_id, status="failed")
        raise
