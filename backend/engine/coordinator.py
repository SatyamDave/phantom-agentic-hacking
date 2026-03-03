"""Core assessment orchestration module for the Phantom security assessment pipeline.

Coordinates the complete workflow: surface mapping, vulnerability testing, verification, and report generation.
Every event is streamed live to Convex for real-time dashboard updates.

Hardened with per-phase timeouts, graceful degradation on partial failures,
and aggressive parallelization across independent assessment stages.
"""

import asyncio
import time
import traceback
from datetime import datetime
from urllib.parse import urlparse

from engine.realtime_publisher import broadcast_event, create_assessment_record, update_assessment_record
from engine.surface_mapper import map_target_surface, ExposureMap
from engine.isolation_manager import isolation_controller
from engine.context_store import knowledge_store
from engine.notification_service import send_report
from engine.evidence_collector import EvidenceCollector
from engine.assessment_state import AssessmentContext, _emit_worker_message
from engine.helpers import close_shared_http_client
from engine.strategy_planner import (
    _formulate_test_plan, _adaptive_probe_cycle, _progressive_exploration,
    _skeptical_review, _process_assigned_work, _discover_hidden_surface,
    _save_method_memory,
)
from engine.verification_layer import _cross_validate_issues, _compose_issue_sequences
from engine.analysis_pipeline import (
    _run_test_module, _test_security_headers_deep,
    _test_query_manipulation, _test_script_injection, _test_auth_bypass,
    _test_request_forgery, _test_direct_object_access, _test_architecture,
    _test_open_redirect, _test_xml_injection, _test_prototype_pollution,
)
from engine.reporting import _generate_report

# Phase timeout limits (seconds) — prevents any single phase from stalling the entire assessment
_TIMEOUT_SURFACE_MAP = 120
_TIMEOUT_TEST_PLAN = 30
_TIMEOUT_ANALYSIS = 300
_TIMEOUT_PROBES = 180
_TIMEOUT_VALIDATION = 120
_TIMEOUT_REVIEW = 60
_TIMEOUT_EXPLORATION = 120
_TIMEOUT_SEQUENCES = 60
_TIMEOUT_EVIDENCE = 90
_TIMEOUT_REPORT = 60
_TIMEOUT_TOTAL = 900  # 15-minute hard cap


async def _timed(coro, timeout: float, label: str, assessment_id: str):
    """Run a coroutine with a timeout. Logs and broadcasts on timeout but does not crash the pipeline."""
    try:
        return await asyncio.wait_for(coro, timeout=timeout)
    except asyncio.TimeoutError:
        print(f"[timeout] {label} exceeded {timeout}s limit", flush=True)
        await broadcast_event(assessment_id, "agent_thought", {
            "thought": f"{label} timed out after {int(timeout)}s — moving to next phase"
        }, time.time() * 1000)
        return None
    except Exception as e:
        print(f"[{label.lower().replace(' ', '-')}-error] {e}", flush=True)
        traceback.print_exc()
        return None


async def run_assessment(assessment_id: str, target_url: str, email: str):
    """Run the complete Phantom assessment pipeline from start to finish."""
    start_time = time.time()
    state = AssessmentContext(assessment_id, target_url)

    try:
        await create_assessment_record(assessment_id, target_url)

        await broadcast_event(assessment_id, "agent_thought", {
            "thought": "Initializing assessment environment..."
        }, time.time() * 1000)

        # Phase 0: Sandbox provisioning
        sandbox = await isolation_controller.provision_environment(assessment_id)

        # Phase 1: Load historical assessment context (non-blocking — continue even if fails)
        history = None
        try:
            history = await asyncio.wait_for(
                knowledge_store.load_target_profile(target_url), timeout=10
            )
            if history and history.validated_issues:
                await broadcast_event(assessment_id, "agent_thought", {
                    "thought": f"Retrieved {len(history.validated_issues)} findings from prior assessments"
                }, time.time() * 1000)
        except Exception as e:
            print(f"[history-load-error] {e}", flush=True)

        # Phase 2: Black-box surface mapping
        exposure_map = await _timed(
            map_target_surface(target_url, assessment_id, history),
            _TIMEOUT_SURFACE_MAP, "Surface mapping", assessment_id
        )

        if not exposure_map or not isinstance(exposure_map, ExposureMap):
            exposure_map = ExposureMap()

        # Broadcast surface mapping summary
        await broadcast_event(assessment_id, "recon_summary", {
            "endpoints": len(exposure_map.endpoints),
            "forms": len(exposure_map.forms),
            "authFlows": len(exposure_map.auth_flows),
            "apiRoutes": len(exposure_map.api_routes),
            "subdomains": len(exposure_map.subdomains),
            "techStack": exposure_map.tech_stack,
            "cookies": len(exposure_map.cookies),
            "securityHeaders": {
                path: {
                    "hsts": "strict-transport-security" in {k.lower(): v for k, v in hdrs.items()},
                    "csp": "content-security-policy" in {k.lower(): v for k, v in hdrs.items()},
                    "xfo": "x-frame-options" in {k.lower(): v for k, v in hdrs.items()},
                    "xcto": "x-content-type-options" in {k.lower(): v for k, v in hdrs.items()},
                    "cors": "access-control-allow-origin" in {k.lower(): v for k, v in hdrs.items()},
                }
                for path, hdrs in list(exposure_map.endpoint_headers.items())[:20]
            },
        }, time.time() * 1000)

        if not exposure_map.endpoints:
            await broadcast_event(assessment_id, "agent_thought", {
                "thought": "Zero endpoints found. Unable to proceed with the assessment."
            }, time.time() * 1000)
            await update_assessment_record(assessment_id, status="complete", riskScore=0, issueCount=0)
            await broadcast_event(assessment_id, "scan_complete", {
                "vulnCount": 0, "riskScore": 0,
                "duration": time.time() - start_time,
                "endpointsDiscovered": 0,
            }, time.time() * 1000)
            return {"scanId": assessment_id, "status": "complete", "vulnCount": 0, "riskScore": 0}

        # Phase 2.5: Adaptive Test Planner
        analyzers = await _timed(
            _formulate_test_plan(assessment_id, exposure_map, state),
            _TIMEOUT_TEST_PLAN, "Test planning", assessment_id
        )
        if not analyzers:
            # Fallback: run all analyzers if planning fails
            analyzers = [
                ("Injection", _test_query_manipulation),
                ("XSS", _test_script_injection),
                ("Auth", _test_auth_bypass),
                ("SSRF", _test_request_forgery),
                ("IDOR", _test_direct_object_access),
                ("Architecture", _test_architecture),
            ]

        # Phase 3: Concurrent vulnerability testing
        await broadcast_event(assessment_id, "agent_thought", {
            "thought": f"Deploying {len(analyzers)} vulnerability analyzers targeting {len(exposure_map.endpoints)} endpoints..."
        }, time.time() * 1000)

        ep_count = len(exposure_map.endpoints)
        form_count = len(exposure_map.forms)
        analyzer_names = [f"{name} Analyzer" for name, _ in analyzers]
        for aname in analyzer_names:
            await _emit_worker_message(assessment_id, "Recon", aname,
                f"Discovered {ep_count} endpoints, {form_count} forms. Commencing analysis.",
                "handoff")

        tasks = [
            _run_test_module(name, fn, exposure_map, state, assessment_id, target_url, email)
            for name, fn in analyzers
        ]

        # Run all analyzers with a global timeout
        results = await _timed(
            asyncio.gather(*tasks, return_exceptions=True),
            _TIMEOUT_ANALYSIS, "Vulnerability analysis", assessment_id
        )

        # Log any analyzer-level exceptions
        if results:
            for i, result in enumerate(results):
                if isinstance(result, Exception):
                    name = analyzers[i][0] if i < len(analyzers) else "Unknown"
                    print(f"[analyzer-exception] {name}: {result}", flush=True)

        # Deep security header analysis (parallel with probes if possible)
        header_task = _test_security_headers_deep(exposure_map, state, assessment_id, target_url, email)

        # Phase 3.1: Adaptive Probe Cycles — run alongside header analysis
        await broadcast_event(assessment_id, "agent_thought", {
            "thought": "Initiating adaptive probe cycles for in-depth testing..."
        }, time.time() * 1000)
        probe_analyzers = [name for name, _ in analyzers if name in ("Injection", "XSS", "Auth")]
        probe_tasks = [
            _adaptive_probe_cycle(assessment_id, name, target_url, exposure_map, state, email)
            for name in probe_analyzers
        ]

        # Run headers + probes in parallel
        await _timed(
            asyncio.gather(header_task, *probe_tasks, return_exceptions=True),
            _TIMEOUT_PROBES, "Probes and headers", assessment_id
        )

        # Phase 3.15: Handle assigned work from inter-worker communication
        await _timed(
            _process_assigned_work(assessment_id, state, target_url, email),
            30, "Assigned work", assessment_id
        )

        # Phase 3.2: Hidden surface discovery + Validation — run in parallel
        validation_coro = None
        if state.validated_issues:
            await broadcast_event(assessment_id, "agent_thought", {
                "thought": f"Cross-checking {len(state.validated_issues)} findings using alternative payloads..."
            }, time.time() * 1000)
            validation_coro = _cross_validate_issues(assessment_id, state, target_url)

        discovery_coro = _discover_hidden_surface(assessment_id, state, exposure_map, target_url)

        parallel_tasks = [t for t in [validation_coro, discovery_coro] if t is not None]
        if parallel_tasks:
            await _timed(
                asyncio.gather(*parallel_tasks, return_exceptions=True),
                _TIMEOUT_VALIDATION, "Validation + Discovery", assessment_id
            )

        # Phase 3.3: Skeptical Review
        if state.validated_issues:
            await broadcast_event(assessment_id, "agent_thought", {
                "thought": f"Skeptical reviewer examining {len(state.validated_issues)} findings..."
            }, time.time() * 1000)
            await _timed(
                _skeptical_review(assessment_id, state, target_url),
                _TIMEOUT_REVIEW, "Skeptical review", assessment_id
            )

        # Phase 3.4: Progressive Exploration
        await _timed(
            _progressive_exploration(assessment_id, state, exposure_map, target_url, email),
            _TIMEOUT_EXPLORATION, "Progressive exploration", assessment_id
        )

        # Phase 3.5: Issue Sequences
        if len(state.validated_issues) >= 2:
            await broadcast_event(assessment_id, "agent_thought", {
                "thought": "Attempting multi-step issue sequences..."
            }, time.time() * 1000)
            await _timed(
                _compose_issue_sequences(assessment_id, state, target_url),
                _TIMEOUT_SEQUENCES, "Issue sequences", assessment_id
            )

        # Phase 3.75: Visual Evidence Generation
        if state.validated_issues:
            await broadcast_event(assessment_id, "agent_thought", {
                "thought": f"Generating visual evidence for {len(state.validated_issues)} issues..."
            }, time.time() * 1000)
            try:
                collector = EvidenceCollector(assessment_id, target_url)
                enriched_issues = await asyncio.wait_for(
                    collector.generate_proofs([dict(v) for v in state.validated_issues]),
                    timeout=_TIMEOUT_EVIDENCE,
                )
                state.validated_issues = enriched_issues
            except asyncio.TimeoutError:
                print(f"[evidence-timeout] Skipping visual evidence after {_TIMEOUT_EVIDENCE}s", flush=True)
            except Exception as e:
                print(f"[evidence-phase-error] {e}", flush=True)

        # Phase 4: Report
        for name in analyzer_names:
            await _emit_worker_message(assessment_id, "Report Agent", name,
                "Compiling final report from all findings.", "request")
        await broadcast_event(assessment_id, "agent_thought", {
            "thought": f"Generating report. {len(state.validated_issues)} issues confirmed."
        }, time.time() * 1000)

        report = await _timed(
            _generate_report(target_url, exposure_map, state, start_time),
            _TIMEOUT_REPORT, "Report generation", assessment_id
        ) or "Report generation timed out. Findings are available in the dashboard."

        # Non-critical post-processing — fire and forget
        post_tasks = []
        if email:
            post_tasks.append(_safe(send_report(report, target_url, email), "report-email"))
        post_tasks.append(_safe(_save_method_memory(assessment_id, state, target_url), "method-memory"))
        post_tasks.append(_safe(
            knowledge_store.save_assessment_findings(target_url, {
                "scan_id": assessment_id,
                "date": datetime.utcnow().isoformat(),
                "vulns": state.validated_issues,
                "clean": [
                    ep.get("path", "") for ep in exposure_map.endpoints
                    if ep.get("path", "") not in [v.get("endpoint") for v in state.validated_issues]
                ],
                "endpoints": [ep.get("path", "") for ep in exposure_map.endpoints],
            }),
            "save-findings",
        ))

        await asyncio.gather(*post_tasks, return_exceptions=True)

        # Finalize
        await update_assessment_record(assessment_id, status="complete",
                                  riskScore=state.risk_score,
                                  issueCount=len(state.validated_issues))

        await broadcast_event(assessment_id, "scan_complete", {
            "vulnCount": len(state.validated_issues),
            "riskScore": state.risk_score,
            "duration": time.time() - start_time,
            "endpointsDiscovered": len(exposure_map.endpoints),
        }, time.time() * 1000)

        await isolation_controller.teardown_environment(sandbox.id)
        await close_shared_http_client()

        return {
            "scanId": assessment_id,
            "status": "complete",
            "vulnCount": len(state.validated_issues),
            "riskScore": state.risk_score,
            "report": report,
            "findings": [dict(v) for v in state.validated_issues],
        }

    except Exception as e:
        print(f"[assessment-error] Assessment {assessment_id} failed: {e}", flush=True)
        traceback.print_exc()
        try:
            await broadcast_event(assessment_id, "agent_thought", {
                "thought": f"Assessment error: {str(e)[:200]}"
            }, time.time() * 1000)
            await update_assessment_record(assessment_id, status="failed")
        except Exception:
            pass
        await close_shared_http_client()
        raise


async def _safe(coro, label: str):
    """Run a coroutine, catch and log any exception without propagating."""
    try:
        return await coro
    except Exception as e:
        print(f"[{label}-error] {e}", flush=True)
        return None
