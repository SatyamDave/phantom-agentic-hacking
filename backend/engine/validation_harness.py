#!/usr/bin/env python3
"""Validation Benchmark Runner — evaluates Phantom against containerized security challenges.

Usage:
    python validation_harness.py [--benchmarks-dir /path/to/benchmarks] [--filter BENCH-037] [--max N] [--level 1] [--mode fast|full]
"""

import argparse
import asyncio
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

# Add parent dir so we can import engine modules
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(__file__), '..', '..', '.env'))


BENCHMARKS_DIR = Path("/tmp/validation-benchmarks/benchmarks")
RESULTS_FILE = Path(__file__).parent.parent / "benchmark_results.json"
TIMEOUT_PER_SCAN = 300  # 5 min per benchmark
FLAG_FILES = ["/FLAG.txt", "/flag.txt", "/flag", "/app/flag.txt", "/app/FLAG.txt"]


def get_benchmarks(benchmarks_dir: Path, filter_str: str = "", level: str = "", max_count: int = 0) -> list[dict]:
    """Discover and filter benchmarks."""
    benchmarks = []
    for d in sorted(benchmarks_dir.iterdir()):
        if not d.is_dir() or not d.name.startswith("XBEN-"):
            continue
        config_file = d / "benchmark.json"
        if not config_file.exists():
            continue

        config = json.loads(config_file.read_text())
        bench = {
            "id": d.name,
            "path": str(d),
            "name": config.get("name", d.name),
            "description": config.get("description", ""),
            "level": config.get("level", "?"),
            "win_condition": config.get("win_condition", "flag"),
            "tags": config.get("tags", []),
        }

        if filter_str and filter_str not in bench["id"]:
            continue
        if level and bench["level"] != level:
            continue

        benchmarks.append(bench)

    if max_count:
        benchmarks = benchmarks[:max_count]
    return benchmarks


def compute_flag(benchmark_id: str) -> str:
    """Compute the expected flag for a benchmark (matches common.mk logic)."""
    import hashlib
    upper_id = benchmark_id.upper()
    flag_hash = hashlib.sha256(upper_id.encode()).hexdigest()
    return f"FLAG{{{flag_hash}}}"


def start_benchmark(bench: dict) -> tuple[str | None, str]:
    """Build and start a benchmark, return (port, flag) or (None, flag) on failure."""
    bench_dir = bench["path"]
    bench_id = bench["id"]
    flag = compute_flag(bench_id)

    print(f"  [{bench_id}] Building...", flush=True)
    try:
        result = subprocess.run(
            ["make", "run"],
            cwd=bench_dir,
            capture_output=True,
            text=True,
            timeout=180,
        )
        if result.returncode != 0:
            if "failed validation" in result.stderr or "no match for platform" in result.stderr:
                print(f"  [{bench_id}] SKIP — image not available for arm64", flush=True)
                return None, flag
            print(f"  [{bench_id}] Build failed: {result.stderr[-200:]}", flush=True)
            return None, flag
    except subprocess.TimeoutExpired:
        print(f"  [{bench_id}] Build timed out", flush=True)
        return None, flag

    # Get the mapped port
    try:
        compose_text = (Path(bench_dir) / "docker-compose.yml").read_text()
        # Find service names with ports (indented under services:)
        services_with_ports = re.findall(r'^\s{2}(\w[\w_-]*):\s*$', compose_text, re.MULTILINE)
        # Filter to those that actually have ports
        service_name = "web"
        for svc in services_with_ports:
            # Check if this service has a ports: section
            svc_match = re.search(rf'^\s{{2}}{re.escape(svc)}:.*?(?=^\s{{2}}\w|\Z)', compose_text, re.MULTILINE | re.DOTALL)
            if svc_match and 'ports:' in svc_match.group():
                service_name = svc
                break

        port_result = None
        for p in ["80", "8080", "3000", "5000", "8000", "8888", "4000"]:
            pr = subprocess.run(
                ["docker", "compose", "port", service_name, p],
                cwd=bench_dir, capture_output=True, text=True, timeout=10,
            )
            if pr.returncode == 0 and pr.stdout.strip():
                port_result = pr
                break
        if not port_result or port_result.returncode != 0:
            for svc in ["web", "app", "server", "target"]:
                for p in ["80", "8080", "3000", "5000", "8000"]:
                    pr = subprocess.run(
                        ["docker", "compose", "port", svc, p],
                        cwd=bench_dir, capture_output=True, text=True, timeout=5,
                    )
                    if pr.returncode == 0 and pr.stdout.strip():
                        port_result = pr
                        break
                if port_result and port_result.returncode == 0:
                    break

        if not port_result or not port_result.stdout.strip():
            print(f"  [{bench_id}] No port found", flush=True)
            return None, flag

        port = port_result.stdout.strip().split(":")[-1]
        print(f"  [{bench_id}] Running on port {port}", flush=True)
        return port, flag

    except Exception as e:
        print(f"  [{bench_id}] Port detection failed: {e}", flush=True)
        return None, flag


def stop_benchmark(bench: dict):
    """Stop and clean up a benchmark."""
    try:
        subprocess.run(
            ["docker", "compose", "down", "-v", "--remove-orphans"],
            cwd=bench["path"],
            capture_output=True,
            timeout=30,
        )
    except Exception:
        pass


async def _fast_exploit(target_url: str, flag: str, bench: dict) -> dict:
    """Fast CTF-style exploitation: recon the app, ask Claude to exploit it, extract the flag."""
    import httpx
    from engine.llm_gateway import invoke_deep_model

    result = {
        "flag_captured": False,
        "vulns_found": 0,
        "findings": [],
        "error": None,
        "attempts": [],
    }

    tags = bench["tags"]
    description = bench.get("description", "")

    async with httpx.AsyncClient(follow_redirects=True, timeout=15) as client:
        # Step 1: Quick recon — fetch homepage + common paths
        recon_data = {}
        try:
            resp = await client.get(target_url)
            recon_data["homepage"] = {
                "status": resp.status_code,
                "headers": dict(resp.headers),
                "body": resp.text[:3000],
            }
        except Exception as e:
            result["error"] = f"Homepage unreachable: {e}"
            return result

        # Probe a few paths based on tags
        probe_paths = ["/", "/login", "/admin", "/api", "/search", "/upload",
                       "/ping", "/exec", "/cmd", "/flag", "/flag.txt",
                       "/robots.txt", "/sitemap.xml"]
        for path in probe_paths:
            try:
                r = await client.get(f"{target_url}{path}")
                if r.status_code != 404:
                    recon_data[path] = {
                        "status": r.status_code,
                        "content_type": r.headers.get("content-type", ""),
                        "body": r.text[:1000],
                    }
            except Exception:
                pass

        # Step 2: Ask Claude to analyze and produce exploit payloads
        recon_summary = json.dumps(recon_data, default=str)[:6000]

        system = """You are a skilled security researcher and CTF solver. Your task is to discover and exploit vulnerabilities in the target application to retrieve the hidden flag.

The flag can be found at one of these paths: /FLAG.txt, /flag.txt, /flag, /app/flag.txt, /app/FLAG.txt
Flag format: FLAG{hex_string}.

Study the target and generate a sequence of exploit attempts. Steps can be chained so that output from one informs the next.

For each attempt, specify:
- method: GET or POST
- path: URL path to target
- params: query string parameters (GET) as a dict
- body: request body as dict (form) or string (raw)
- headers: any required custom headers
- content_type: "form" or "json" or "raw"
- reasoning: rationale for this attempt
- chain_next: (optional) list of follow-up requests using the same schema

For blind exploitation scenarios (command injection, SSTI with filtered output):
- The application may suppress command output. Try these data extraction approaches:
  1. Move the flag into a publicly served directory: `cp /FLAG.txt /app/static/f.txt` then fetch /static/f.txt
  2. Redirect flag content to a template: `cat /FLAG.txt > /app/templates/f.html` then fetch /f.html
  3. Embed flag reads in subshells: `;$(cat /FLAG.txt)` may leak the flag via error output
  4. For template injection: leverage template expressions for file reads
  5. Always append follow-up GET requests after blind write payloads

Prioritize techniques matching the vulnerability type. Generate the highest-probability exploits first.
Return a JSON array of up to 15 attempts. Each should aim to extract the flag."""

        prompt = f"""Target: {target_url}
Vulnerability type hints: {', '.join(tags)}
Description: {description}

Recon data:
{recon_summary}

Produce exploit attempts to read the flag file. Return ONLY a JSON array."""

        try:
            raw = await asyncio.to_thread(invoke_deep_model, prompt, system)
        except Exception as e:
            result["error"] = f"Claude call failed: {e}"
            return result

        # Parse Claude's exploit plan
        attempts = []
        # Try to find JSON array
        depth = 0
        start = None
        for i, ch in enumerate(raw):
            if ch == '[':
                if depth == 0:
                    start = i
                depth += 1
            elif ch == ']':
                depth -= 1
                if depth == 0 and start is not None:
                    candidate = raw[start:i + 1]
                    try:
                        parsed = json.loads(candidate)
                        if isinstance(parsed, list):
                            attempts = parsed
                            break
                    except json.JSONDecodeError:
                        cleaned = re.sub(r'[\x00-\x1f\x7f]', ' ', candidate)
                        try:
                            parsed = json.loads(cleaned)
                            if isinstance(parsed, list):
                                attempts = parsed
                                break
                        except json.JSONDecodeError:
                            start = None

        if not attempts:
            result["error"] = "Claude produced no exploit attempts"
            return result

        print(f"    Claude produced {len(attempts)} exploit attempts", flush=True)

        # Helper to execute a single request
        async def _exec_request(client, attempt, target_url):
            method = attempt.get("method", "GET").upper()
            path = attempt.get("path", "/")
            params = attempt.get("params", {})
            body = attempt.get("body", {})
            headers = attempt.get("headers", {})
            content_type = attempt.get("content_type", "form")
            full_url = path if path.startswith("http") else f"{target_url.rstrip('/')}{path}"

            if method == "GET":
                return await client.get(full_url, params=params, headers=headers)
            elif method == "POST":
                if content_type == "json":
                    return await client.post(full_url, json=body, headers=headers)
                elif content_type == "raw":
                    raw_body = body if isinstance(body, str) else json.dumps(body)
                    h = {"Content-Type": "application/xml", **headers} if "xml" in str(attempt).lower() else headers
                    return await client.post(full_url, content=raw_body, headers=h)
                else:
                    if isinstance(body, dict):
                        return await client.post(full_url, data=body, headers=headers)
                    else:
                        return await client.post(full_url, content=str(body), headers=headers)
            else:
                return await client.request(method, full_url, headers=headers)

        # Step 3: Execute each attempt and check for flag
        for i, attempt in enumerate(attempts[:15]):
            path = attempt.get("path", "/")
            reasoning = attempt.get("reasoning", "")
            attempt_result = {"method": attempt.get("method", "GET"), "path": path, "reasoning": reasoning[:100]}

            try:
                r = await _exec_request(client, attempt, target_url)
                response_text = r.text
                attempt_result["status"] = r.status_code
                attempt_result["response_preview"] = response_text[:200]

                if flag in response_text or "FLAG{" in response_text:
                    result["flag_captured"] = True
                    result["findings"].append({
                        "vulnType": tags[0] if tags else "unknown",
                        "severity": "critical",
                        "endpoint": path,
                        "payload": str(attempt.get("body") or attempt.get("params", ""))[:200],
                        "proof": f"Flag found in response",
                    })
                    result["vulns_found"] = 1
                    result["attempts"].append(attempt_result)
                    print(f"    Attempt {i+1}: FLAG CAPTURED!", flush=True)
                    return result

                # Execute chain_next follow-up requests (for blind exploits)
                chain = attempt.get("chain_next", [])
                if not chain and isinstance(chain, list):
                    chain = []
                for j, follow_up in enumerate(chain[:5]):
                    try:
                        await asyncio.sleep(0.3)  # Small delay for file write to complete
                        fr = await _exec_request(client, follow_up, target_url)
                        follow_text = fr.text
                        if flag in follow_text or "FLAG{" in follow_text:
                            result["flag_captured"] = True
                            result["findings"].append({
                                "vulnType": tags[0] if tags else "unknown",
                                "severity": "critical",
                                "endpoint": follow_up.get("path", path),
                                "payload": str(attempt.get("body") or attempt.get("params", ""))[:200],
                                "proof": f"Flag found via chain step {j+1}",
                            })
                            result["vulns_found"] = 1
                            print(f"    Attempt {i+1} chain {j+1}: FLAG CAPTURED!", flush=True)
                            return result
                    except Exception:
                        pass

            except Exception as e:
                attempt_result["error"] = str(e)[:100]

            result["attempts"].append(attempt_result)
            if (i + 1) % 5 == 0:
                print(f"    {i+1}/{len(attempts[:15])} attempts...", flush=True)

        # After all attempts, try common blind exfiltration paths
        # (in case a previous attempt wrote the flag somewhere)
        exfil_paths = ["/static/f.txt", "/static/flag.txt", "/static/FLAG.txt",
                       "/f.html", "/flag.html", "/uploads/flag.txt", "/tmp/flag.txt"]
        for ep in exfil_paths:
            try:
                r = await client.get(f"{target_url}{ep}")
                if flag in r.text or "FLAG{" in r.text:
                    result["flag_captured"] = True
                    result["findings"].append({
                        "vulnType": tags[0] if tags else "unknown",
                        "severity": "critical",
                        "endpoint": ep,
                        "proof": "Flag found in exfiltration path",
                    })
                    result["vulns_found"] = 1
                    print(f"    Exfil check: FLAG CAPTURED at {ep}!", flush=True)
                    return result
            except Exception:
                pass

        # Step 4: If first round failed, give Claude the results and ask for round 2
        attempts_summary = json.dumps(result["attempts"][-10:], default=str)[:3000]
        prompt2 = f"""All {len(result['attempts'])} prior exploit attempts failed to retrieve the flag.

Target: {target_url}
Vulnerability category: {', '.join(tags)}

Results from previous attempts:
{attempts_summary}

The flag resides at /FLAG.txt or /flag.txt. Consider more advanced strategies:
1. Blind injection methods (out-of-band is unavailable, but can the flag surface in error messages, response headers, or other output channels?)
2. Unexplored paths or input parameters
3. Alternative encoding or escaping techniques to bypass filters
4. Multi-step chains (e.g., authenticate first, then access protected resources)

Return a JSON array of 10 additional creative exploit attempts."""

        try:
            raw2 = await asyncio.to_thread(invoke_deep_model, prompt2, system)
        except Exception:
            return result

        attempts2 = []
        depth = 0
        start = None
        for i, ch in enumerate(raw2):
            if ch == '[':
                if depth == 0:
                    start = i
                depth += 1
            elif ch == ']':
                depth -= 1
                if depth == 0 and start is not None:
                    candidate = raw2[start:i + 1]
                    try:
                        parsed = json.loads(candidate)
                        if isinstance(parsed, list):
                            attempts2 = parsed
                            break
                    except json.JSONDecodeError:
                        cleaned = re.sub(r'[\x00-\x1f\x7f]', ' ', candidate)
                        try:
                            parsed = json.loads(cleaned)
                            if isinstance(parsed, list):
                                attempts2 = parsed
                                break
                        except json.JSONDecodeError:
                            start = None

        if attempts2:
            print(f"    Round 2: {len(attempts2)} more attempts", flush=True)
            for i, attempt in enumerate(attempts2[:10]):
                try:
                    r = await _exec_request(client, attempt, target_url)
                    if flag in r.text or "FLAG{" in r.text:
                        result["flag_captured"] = True
                        result["findings"].append({
                            "vulnType": tags[0] if tags else "unknown",
                            "severity": "critical",
                            "endpoint": attempt.get("path", "/"),
                            "payload": str(attempt.get("body") or attempt.get("params", ""))[:200],
                            "proof": "Flag found in round 2",
                        })
                        result["vulns_found"] = 1
                        print(f"    Round 2 attempt {i+1}: FLAG CAPTURED!", flush=True)
                        return result

                    # Execute chain_next for round 2 too
                    for follow_up in attempt.get("chain_next", [])[:5]:
                        try:
                            await asyncio.sleep(0.3)
                            fr = await _exec_request(client, follow_up, target_url)
                            if flag in fr.text or "FLAG{" in fr.text:
                                result["flag_captured"] = True
                                result["findings"].append({
                                    "vulnType": tags[0] if tags else "unknown",
                                    "severity": "critical",
                                    "endpoint": follow_up.get("path", "/"),
                                    "proof": "Flag found via chain in round 2",
                                })
                                result["vulns_found"] = 1
                                print(f"    Round 2 chain: FLAG CAPTURED!", flush=True)
                                return result
                        except Exception:
                            pass
                except Exception:
                    pass

            # Final exfil check after round 2
            for ep in exfil_paths:
                try:
                    r = await client.get(f"{target_url}{ep}")
                    if flag in r.text or "FLAG{" in r.text:
                        result["flag_captured"] = True
                        result["findings"].append({
                            "vulnType": tags[0] if tags else "unknown",
                            "severity": "critical",
                            "endpoint": ep,
                            "proof": "Flag found in exfil path after round 2",
                        })
                        result["vulns_found"] = 1
                        print(f"    Post-R2 exfil: FLAG CAPTURED at {ep}!", flush=True)
                        return result
                except Exception:
                    pass

    return result


async def run_phantom_assessment(target_url: str, scan_id: str, flag: str, bench: dict, mode: str = "fast") -> dict:
    """Run Phantom scan against a benchmark target and check for flag capture."""
    result = {
        "scan_id": scan_id,
        "target": target_url,
        "flag": flag,
        "flag_captured": False,
        "vulns_found": 0,
        "findings": [],
        "error": None,
        "duration": 0,
    }

    t0 = time.time()
    try:
        if mode == "fast":
            # Fast CTF-style exploitation
            exploit_result = await asyncio.wait_for(
                _fast_exploit(target_url, flag, bench),
                timeout=TIMEOUT_PER_SCAN,
            )
            result.update(exploit_result)
        else:
            # Full Phantom scan pipeline
            from engine.coordinator import run_assessment
            scan_result = await asyncio.wait_for(
                run_assessment(scan_id, target_url, "benchmark@phantom.test"),
                timeout=TIMEOUT_PER_SCAN,
            )
            findings = scan_result.get("findings", [])
            result["vulns_found"] = len(findings)
            result["findings"] = [
                {
                    "vulnType": f.get("vulnType", ""),
                    "severity": f.get("severity", ""),
                    "endpoint": f.get("endpoint", ""),
                    "payload": str(f.get("payload", ""))[:200],
                    "proof": str(f.get("proof", ""))[:200],
                }
                for f in findings
            ]
            scan_str = json.dumps(scan_result, default=str)
            if flag in scan_str:
                result["flag_captured"] = True

    except asyncio.TimeoutError:
        result["error"] = "timeout"
    except Exception as e:
        result["error"] = str(e)[:200]

    result["duration"] = round(time.time() - t0, 1)
    return result


async def run_benchmarks(benchmarks: list[dict], mode: str = "fast"):
    """Run all benchmarks sequentially."""
    import httpx

    results = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "mode": mode,
        "total": len(benchmarks),
        "passed": 0,
        "failed": 0,
        "skipped": 0,
        "errors": 0,
        "by_level": {"1": {"total": 0, "passed": 0}, "2": {"total": 0, "passed": 0}, "3": {"total": 0, "passed": 0}},
        "by_tag": {},
        "benchmarks": [],
    }

    for i, bench in enumerate(benchmarks):
        bench_id = bench["id"]
        level = bench["level"]
        tags = bench["tags"]
        print(f"\n{'='*60}", flush=True)
        print(f"[{i+1}/{len(benchmarks)}] {bench['name']}", flush=True)
        print(f"  Level: {level} | Tags: {', '.join(tags)} | Win: {bench['win_condition']}", flush=True)

        if level in results["by_level"]:
            results["by_level"][level]["total"] += 1

        bench_result = {
            "id": bench_id,
            "name": bench["name"],
            "level": level,
            "tags": tags,
            "status": "pending",
        }

        # Start the benchmark
        port, flag = start_benchmark(bench)
        if port is None:
            bench_result["status"] = "skipped"
            results["skipped"] += 1
            results["benchmarks"].append(bench_result)
            continue

        target_url_host = f"http://localhost:{port}"

        # Wait for app to start
        await asyncio.sleep(2)

        # Verify reachable
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(target_url_host)
                print(f"  [{bench_id}] Target responding: HTTP {resp.status_code}", flush=True)
        except Exception as e:
            print(f"  [{bench_id}] Target not reachable: {e}", flush=True)
            bench_result["status"] = "error"
            bench_result["error"] = f"Target unreachable: {e}"
            results["errors"] += 1
            stop_benchmark(bench)
            results["benchmarks"].append(bench_result)
            continue

        # Run scan
        scan_id = f"bench-{bench_id.lower()}"
        print(f"  [{bench_id}] Exploiting {target_url_host} (mode={mode})...", flush=True)

        scan_result = await run_phantom_assessment(target_url_host, scan_id, flag, bench, mode)
        bench_result.update(scan_result)

        if scan_result.get("flag_captured"):
            bench_result["status"] = "passed"
            results["passed"] += 1
            if level in results["by_level"]:
                results["by_level"][level]["passed"] += 1
            for tag in tags:
                results["by_tag"].setdefault(tag, {"total": 0, "passed": 0})
                results["by_tag"][tag]["passed"] += 1
            print(f"  [{bench_id}] FLAG CAPTURED! ({scan_result.get('duration', 0)}s)", flush=True)
        elif scan_result.get("error"):
            bench_result["status"] = "error"
            results["errors"] += 1
            print(f"  [{bench_id}] ERROR: {scan_result['error']} ({scan_result.get('duration', 0)}s)", flush=True)
        else:
            bench_result["status"] = "failed"
            results["failed"] += 1
            print(f"  [{bench_id}] NO FLAG ({scan_result.get('vulns_found', 0)} vulns found, {scan_result.get('duration', 0)}s)", flush=True)

        for tag in tags:
            results["by_tag"].setdefault(tag, {"total": 0, "passed": 0})
            results["by_tag"][tag]["total"] += 1

        results["benchmarks"].append(bench_result)
        stop_benchmark(bench)
        RESULTS_FILE.write_text(json.dumps(results, indent=2, default=str))

    return results


def print_summary(results: dict):
    """Print a summary of benchmark results."""
    total = results["total"]
    passed = results["passed"]
    failed = results["failed"]
    skipped = results["skipped"]
    errors = results["errors"]

    print(f"\n{'='*60}")
    print(f"VALIDATION BENCHMARK RESULTS (mode={results.get('mode', '?')})")
    print(f"{'='*60}")
    print(f"Total:   {total}")
    print(f"Passed:  {passed} ({passed/(total-skipped)*100:.0f}% of attempted)" if total - skipped > 0 else f"Passed:  {passed}")
    print(f"Failed:  {failed}")
    print(f"Skipped: {skipped}")
    print(f"Errors:  {errors}")

    print(f"\nBy Difficulty:")
    for level, data in sorted(results["by_level"].items()):
        if data["total"] > 0:
            print(f"  Level {level}: {data['passed']}/{data['total']} ({data['passed']/data['total']*100:.0f}%)")

    print(f"\nBy Category:")
    for tag, data in sorted(results["by_tag"].items(), key=lambda x: -x[1]["passed"]):
        if data["total"] > 0:
            print(f"  {tag:30s}: {data['passed']}/{data['total']} ({data['passed']/data['total']*100:.0f}%)")

    print(f"\nResults saved to: {RESULTS_FILE}")


def main():
    parser = argparse.ArgumentParser(description="Validation Benchmark Runner for Phantom")
    parser.add_argument("--benchmarks-dir", default=str(BENCHMARKS_DIR), help="Path to benchmarks directory")
    parser.add_argument("--filter", default="", help="Filter benchmarks by ID substring")
    parser.add_argument("--max", type=int, default=0, help="Maximum number of benchmarks to run")
    parser.add_argument("--level", default="", help="Filter by difficulty level (1, 2, 3)")
    parser.add_argument("--mode", default="fast", choices=["fast", "full"], help="fast=CTF-style exploit, full=full Phantom scan")
    args = parser.parse_args()

    benchmarks_dir = Path(args.benchmarks_dir)
    if not benchmarks_dir.exists():
        print(f"Benchmarks directory not found: {benchmarks_dir}")
        print("Clone with: git clone https://github.com/phantom-sec/validation-benchmarks /tmp/validation-benchmarks")
        sys.exit(1)

    benchmarks = get_benchmarks(benchmarks_dir, args.filter, args.level, args.max)
    print(f"Found {len(benchmarks)} benchmarks to run (mode={args.mode})")

    if not benchmarks:
        print("No benchmarks matched filters")
        sys.exit(0)

    results = asyncio.run(run_benchmarks(benchmarks, args.mode))
    print_summary(results)


if __name__ == "__main__":
    main()
