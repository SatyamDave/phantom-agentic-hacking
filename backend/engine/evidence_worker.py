#!/usr/bin/env python3
"""Standalone Playwright worker — runs in a separate process to avoid fork crashes.

Usage: echo '<json>' | python3 evidence_worker.py
Input (stdin): JSON with {scan_id, target_url, vulns: [...], proof_dir, convex_url}
Output (stdout): JSON with {results: {key: proof_result, ...}, events: [...]}
"""

import asyncio
import base64
import json
import os
import re
import sys
import time
import traceback
from pathlib import Path

# Playwright import — safe because this process is single-threaded
from playwright.async_api import async_playwright

# Import llm gateway + realtime publisher from the backend directory
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from engine.llm_gateway import invoke_deep_model
from engine.realtime_publisher import broadcast_event

PROOF_TIMEOUT = int(os.getenv("PROOF_TIMEOUT_SECONDS", "30"))

PLAYWRIGHT_SYSTEM_PROMPT = """You are a security testing automation expert. Given a confirmed vulnerability, generate a JSON array of Playwright browser automation steps to visually reproduce the exploit.

Each step is an object with an "action" field and relevant parameters. Available actions:

1. "goto" — Navigate to a URL
   {"action": "goto", "url": "https://target.com/path", "description": "Navigate to login page"}

2. "fill" — Fill a form field
   {"action": "fill", "selector": "#username", "value": "admin' OR 1=1--", "description": "Enter SQLi payload"}

3. "click" — Click an element
   {"action": "click", "selector": "button[type=submit]", "description": "Submit form"}

4. "type" — Type text character by character
   {"action": "type", "selector": "#search", "value": "<script>alert(1)</script>", "description": "Type XSS payload"}

5. "press" — Press a key
   {"action": "press", "selector": "body", "key": "Enter"}

6. "wait" — Wait for a duration (ms)
   {"action": "wait", "ms": 1000}

7. "wait_for_selector" — Wait for element to appear
   {"action": "wait_for_selector", "selector": ".error-message"}

8. "api_request" — Make an HTTP request and render the response in the browser for visual proof.
   Use this for API-only exploits that don't have browser forms (missing headers, SSRF, etc.).
   {"action": "api_request", "method": "POST", "url": "https://target.com/api/login",
    "body": "{\\"user\\": \\"' OR 1=1--\\"}", "headers": {"Content-Type": "application/json"},
    "description": "Send SQL injection to API"}

9. "screenshot" — Take an explicit screenshot at this point
   {"action": "screenshot", "description": "Capture proof of SQL error"}

10. "evaluate" — Execute JavaScript in the page
    {"action": "evaluate", "expression": "document.cookie"}

Rules:
- Always start with a "goto" to the target page or vulnerable endpoint
- For form-based exploits: navigate to form, fill fields with payloads, submit, wait for response
- For API-only exploits (missing headers, SSRF, configuration issues): use "api_request" to make the HTTP call and display the response
- For missing security headers: use "api_request" with method "GET", the response headers will be rendered
- For XSS: navigate, inject payload, capture reflected output
- For auth bypass: show login page, submit bypass payload, show authenticated state
- Include "wait" steps (500-1000ms) after navigations and submissions
- Include "description" for every step
- Keep it to 3-8 steps
- Use CSS selectors. Prefer ID selectors, then data attributes, then tag+type.
- The steps execute in Playwright with video recording. Make them visually clear.

Return ONLY a JSON array. No other text."""


def _html_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _render_html(title: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"></head>
<body style="background:#0d1117;color:#c9d1d9;font-family:'Consolas','Monaco',monospace;padding:24px;margin:0">
<div style="border:1px solid #30363d;border-radius:8px;padding:20px;max-width:1200px">
<h2 style="color:#58a6ff;margin:0 0 16px 0;font-size:16px">{title}</h2>
{body}
</div>
<div style="position:fixed;bottom:8px;right:12px;font-size:10px;color:#484f58">Phantom Evidence Agent</div>
</body></html>"""


def _generate_playwright_steps(vuln: dict, target_url: str) -> list[dict]:
    """Use Claude to generate Playwright steps from an issue finding."""
    endpoint = vuln.get("endpoint", "/")
    if endpoint.startswith("http"):
        full_url = endpoint
    else:
        full_url = f"{target_url.rstrip('/')}{endpoint}"

    prompt = f"""Generate Playwright steps to reproduce this vulnerability:

Target URL: {target_url}
Full Endpoint URL: {full_url}
Vulnerability Type: {vuln.get('vulnType', '')}
Severity: {vuln.get('severity', '')}
Endpoint: {vuln.get('endpoint', '')}
HTTP Method: {vuln.get('method', '')}
Payload: {vuln.get('payload', '')}
Proof: {vuln.get('proof', '')}
CWE: {vuln.get('cwe', '')}

Return ONLY a JSON array of step objects."""

    try:
        raw = invoke_deep_model(prompt, PLAYWRIGHT_SYSTEM_PROMPT)
        match = re.search(r'\[.*\]', raw, re.DOTALL)
        if match:
            steps = json.loads(match.group())
            if isinstance(steps, list) and len(steps) > 0:
                return steps
    except Exception as e:
        print(f"[evidence-worker] Claude step generation failed: {e}", file=sys.stderr)

    return _fallback_steps(vuln, target_url)


def _fallback_steps(vuln: dict, target_url: str) -> list[dict]:
    endpoint = vuln.get("endpoint", "/")
    method = vuln.get("method", "GET").upper()
    payload = vuln.get("payload", "")

    if endpoint.startswith("http"):
        full_url = endpoint
    else:
        full_url = f"{target_url.rstrip('/')}{endpoint}"

    if method == "GET":
        url_with_payload = full_url
        if payload and "=" in payload:
            separator = "&" if "?" in full_url else "?"
            url_with_payload = f"{full_url}{separator}{payload}"
        return [
            {"action": "goto", "url": full_url, "description": "Navigate to endpoint (baseline)"},
            {"action": "wait", "ms": 1000},
            {"action": "screenshot", "description": "Baseline state"},
            {"action": "goto", "url": url_with_payload, "description": "Navigate with exploit payload"},
            {"action": "wait", "ms": 1000},
            {"action": "screenshot", "description": "Post-exploit state"},
        ]
    else:
        return [
            {"action": "goto", "url": full_url, "description": "Navigate to endpoint"},
            {"action": "wait", "ms": 1000},
            {"action": "api_request", "method": method, "url": full_url,
             "body": payload, "description": f"Send {method} exploit payload"},
            {"action": "wait", "ms": 500},
            {"action": "screenshot", "description": "Capture response"},
        ]


async def _handle_api_request(page, step: dict, target_url: str):
    url = step.get("url", target_url)
    method = step.get("method", "GET").upper()
    body = step.get("body")
    headers = step.get("headers", {})

    try:
        response = await page.request.fetch(url, method=method, data=body, headers=headers)
        status = response.status
        resp_headers = response.headers
        body_text = await response.text()

        headers_html = "".join(
            f"<div><span style='color:#0ff'>{_html_escape(k)}</span>: {_html_escape(v)}</div>"
            for k, v in resp_headers.items()
        )

        await page.set_content(_render_html(
            f"HTTP {status} &mdash; {method} {_html_escape(url)}",
            f"""
            <div style='margin-bottom:16px'>
                <div style='color:#888;margin-bottom:4px'>Response Headers:</div>
                <div style='background:#111;padding:8px;border-radius:4px;font-size:12px'>{headers_html}</div>
            </div>
            <div>
                <div style='color:#888;margin-bottom:4px'>Response Body:</div>
                <pre style='background:#111;padding:8px;border-radius:4px;white-space:pre-wrap;word-break:break-all;max-height:400px;overflow:auto'>{_html_escape(body_text[:3000])}</pre>
            </div>
            """
        ))
    except Exception as e:
        await page.set_content(_render_html(
            "Request Failed",
            f"<div style='color:#f44'>{_html_escape(str(e))}</div>"
        ))


async def _stream_screenshots(page, scan_id: str, vuln_index: int):
    try:
        while True:
            try:
                screenshot_bytes = await page.screenshot(type='jpeg', quality=70)
                b64 = base64.b64encode(screenshot_bytes).decode()
                await broadcast_event(scan_id, "proof_screenshot", {
                    "vulnIndex": vuln_index,
                    "phase": "live",
                    "base64": b64,
                }, time.time() * 1000)
            except Exception:
                pass
            await asyncio.sleep(0.5)
    except asyncio.CancelledError:
        return


async def _execute_steps(page, steps: list[dict], scan_id: str, vuln_index: int, target_url: str) -> bool:
    success = True
    screenshot_task = asyncio.create_task(_stream_screenshots(page, scan_id, vuln_index))

    try:
        for step in steps:
            action = step.get("action", "")
            desc = step.get("description", action)
            try:
                if action == "goto":
                    url = step.get("url", target_url)
                    await page.goto(url, wait_until="domcontentloaded", timeout=10000)
                elif action == "click":
                    selector = step.get("selector", "")
                    if selector:
                        await page.click(selector, timeout=5000)
                elif action == "fill":
                    selector = step.get("selector", "")
                    value = step.get("value", "")
                    if selector:
                        await page.fill(selector, value, timeout=5000)
                elif action == "type":
                    selector = step.get("selector", "")
                    value = step.get("value", "")
                    if selector:
                        await page.type(selector, value)
                elif action == "press":
                    selector = step.get("selector", "body")
                    key = step.get("key", "Enter")
                    await page.press(selector, key)
                elif action == "wait":
                    ms = min(step.get("ms", 500), 3000)
                    await asyncio.sleep(ms / 1000)
                elif action == "wait_for_selector":
                    selector = step.get("selector", "")
                    if selector:
                        await page.wait_for_selector(selector, timeout=5000)
                elif action == "screenshot":
                    pass  # streaming handles it
                elif action == "api_request":
                    await _handle_api_request(page, step, target_url)
                elif action == "evaluate":
                    expr = step.get("expression", "")
                    if expr:
                        result = await page.evaluate(expr)
                        await page.set_content(_render_html(
                            "JavaScript Result",
                            f"<pre>{_html_escape(str(result)[:3000])}</pre>"
                        ))
                else:
                    print(f"[evidence-worker] Unknown action: {action}", file=sys.stderr)
            except Exception as e:
                print(f"[evidence-worker] Step '{desc}' failed: {e}", file=sys.stderr)
                success = False
    finally:
        screenshot_task.cancel()
        try:
            await screenshot_task
        except asyncio.CancelledError:
            pass

    return success


async def _prove_single(browser, vuln: dict, index: int, scan_id: str, target_url: str, proof_dir: Path) -> dict:
    """Generate evidence for a single issue."""
    playwright_steps = _generate_playwright_steps(vuln, target_url)

    video_dir = proof_dir / f"vuln_{index}_video"
    video_dir.mkdir(exist_ok=True)

    screenshots = []

    context = await browser.new_context(
        record_video_dir=str(video_dir),
        record_video_size={"width": 1280, "height": 720},
        viewport={"width": 1280, "height": 720},
    )
    page = await context.new_page()

    # Passive network capture — our own "DevTools" data
    network_log = []

    def on_request(request):
        network_log.append({
            "type": "request",
            "url": request.url,
            "method": request.method,
            "headers": dict(request.headers),
            "postData": request.post_data,
            "timestamp": time.time() * 1000,
            "resourceType": request.resource_type,
        })

    def on_response(response):
        network_log.append({
            "type": "response",
            "url": response.url,
            "status": response.status,
            "headers": dict(response.headers),
            "timestamp": time.time() * 1000,
        })

    page.on("request", on_request)
    page.on("response", on_response)

    exec_success = False
    try:
        target = vuln.get("endpoint", "/")
        if target.startswith("http"):
            goto_url = target
        else:
            goto_url = f"{target_url.rstrip('/')}{target}"

        await page.goto(goto_url, wait_until="domcontentloaded", timeout=10000)
        await asyncio.sleep(0.5)

        before_path = proof_dir / f"vuln_{index}_before.png"
        await page.screenshot(path=str(before_path))
        screenshots.append(str(before_path))

        before_b64 = base64.b64encode(before_path.read_bytes()).decode()
        await broadcast_event(scan_id, "proof_screenshot", {
            "vulnIndex": index,
            "phase": "before",
            "base64": before_b64,
            "vulnType": vuln.get("vulnType", ""),
        }, time.time() * 1000)

        exec_success = await _execute_steps(page, playwright_steps, scan_id, index, target_url)

        await asyncio.sleep(0.5)
        after_path = proof_dir / f"vuln_{index}_after.png"
        await page.screenshot(path=str(after_path))
        screenshots.append(str(after_path))

        after_b64 = base64.b64encode(after_path.read_bytes()).decode()
        await broadcast_event(scan_id, "proof_screenshot", {
            "vulnIndex": index,
            "phase": "after",
            "base64": after_b64,
            "vulnType": vuln.get("vulnType", ""),
        }, time.time() * 1000)

    except Exception as e:
        print(f"[evidence-worker] Playwright execution error: {e}", file=sys.stderr)
        exec_success = False
    finally:
        # Emit captured network log as our custom "DevTools" data
        if network_log:
            try:
                await broadcast_event(scan_id, "proof_network", {
                    "vulnIndex": index,
                    "entries": network_log[:50],
                    "vulnType": vuln.get("vulnType", ""),
                }, time.time() * 1000)
            except Exception:
                pass
        await context.close()

    video_path = None
    video_files = list(video_dir.glob("*.webm"))
    if video_files:
        video_path = str(video_files[0])

    return {
        "proof_verified": exec_success,
        "video_path": video_path,
        "screenshots": screenshots,
        "playwright_steps": playwright_steps,
        "network_log": network_log[:50],
    }


async def run(input_data: dict):
    scan_id = input_data["scan_id"]
    target_url = input_data["target_url"]
    vulns = input_data["vulns"]
    proof_dir = Path(input_data["proof_dir"])
    proof_dir.mkdir(parents=True, exist_ok=True)

    results = {}

    pw = await async_playwright().start()
    browser = await pw.chromium.launch(headless=True)

    try:
        for i, vuln in enumerate(vulns):
            vuln_key = f"{vuln.get('endpoint', '')}:{vuln.get('vulnType', '')}"

            await broadcast_event(scan_id, "proof_started", {
                "vulnIndex": i,
                "vulnType": vuln.get("vulnType", ""),
                "endpoint": vuln.get("endpoint", ""),
                "total": len(vulns),
            }, time.time() * 1000)

            try:
                proof_result = await asyncio.wait_for(
                    _prove_single(browser, vuln, i, scan_id, target_url, proof_dir),
                    timeout=PROOF_TIMEOUT
                )
                results[vuln_key] = proof_result

                await broadcast_event(scan_id, "proof_complete", {
                    "vulnIndex": i,
                    "success": proof_result.get("proof_verified", False),
                    "video_path": proof_result.get("video_path"),
                    "screenshot_count": len(proof_result.get("screenshots", [])),
                }, time.time() * 1000)

                print(f"[evidence-worker] Proved issue {i}: {vuln.get('vulnType')} — verified={proof_result.get('proof_verified')}", file=sys.stderr)

            except asyncio.TimeoutError:
                print(f"[evidence-worker] Timeout proving issue {i}: {vuln.get('vulnType')}", file=sys.stderr)
                results[vuln_key] = {"proof_verified": False, "proof_error": "timeout"}
                await broadcast_event(scan_id, "proof_complete", {
                    "vulnIndex": i, "success": False, "error": "timeout",
                }, time.time() * 1000)

            except Exception as e:
                print(f"[evidence-worker] Error proving issue {i}: {e}", file=sys.stderr)
                traceback.print_exc(file=sys.stderr)
                results[vuln_key] = {"proof_verified": False, "proof_error": str(e)[:200]}
                await broadcast_event(scan_id, "proof_complete", {
                    "vulnIndex": i, "success": False, "error": str(e)[:200],
                }, time.time() * 1000)

    finally:
        await browser.close()
        await pw.stop()

    # Output results as JSON to stdout
    json.dump({"results": results}, sys.stdout)


if __name__ == "__main__":
    input_data = json.load(sys.stdin)
    asyncio.run(run(input_data))
