# YC Hackathon Phantom - Built by Udaya, Satyam, Varun
"""HUD.ai benchmark — measure Phantom's black-box exploit success rate."""

import asyncio
import httpx
import json
import time
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

BENCHMARK_TARGETS = [
    {
        "name": "OWASP Juice Shop",
        "url": "http://localhost:3000",
        "known_vulns": 20,
        "description": "Intentionally vulnerable Node.js/Angular application",
    },
]

HUD_API_KEY = os.getenv("HUD_API_KEY", "")
PHANTOM_API = os.getenv("PHANTOM_API", "http://localhost:8000")


async def run_benchmark():
    """Run Phantom against benchmark targets and report results."""
    results = []

    async with httpx.AsyncClient(timeout=30) as client:
        for target in BENCHMARK_TARGETS:
            print(f"\n{'='*60}")
            print(f"Benchmarking: {target['name']}")
            print(f"URL: {target['url']}")
            print(f"Known vulns: {target['known_vulns']}")
            print(f"{'='*60}\n")

            start_time = time.time()

            # Start scan
            try:
                resp = await client.post(
                    f"{PHANTOM_API}/scans",
                    json={"url": target["url"], "email": "benchmark@phantom.test"},
                )
                resp.raise_for_status()
                scan_data = resp.json()
                scan_id = scan_data["scanId"]
                print(f"Scan started: {scan_id}")
            except Exception as e:
                print(f"Failed to start scan: {e}")
                continue

            # Poll for completion
            first_vuln_time = None
            vuln_count = 0

            for _ in range(360):  # Max 30 minutes
                await asyncio.sleep(5)

                try:
                    resp = await client.get(f"{PHANTOM_API}/scans/{scan_id}")
                    status_data = resp.json()
                    current_vulns = status_data.get("vulnCount", 0)

                    if current_vulns > vuln_count:
                        if first_vuln_time is None:
                            first_vuln_time = time.time() - start_time
                        vuln_count = current_vulns
                        print(f"  Vulns found: {vuln_count}")

                    if status_data.get("status") in ("complete", "failed"):
                        break

                except Exception:
                    continue

            total_time = time.time() - start_time

            # Calculate metrics
            success_rate = (vuln_count / target["known_vulns"]) * 100 if target["known_vulns"] > 0 else 0

            result = {
                "target": target["name"],
                "url": target["url"],
                "known_vulns": target["known_vulns"],
                "vulns_found": vuln_count,
                "success_rate": round(success_rate, 1),
                "time_to_first_vuln": round(first_vuln_time, 1) if first_vuln_time else None,
                "total_scan_time": round(total_time, 1),
                "risk_score": status_data.get("riskScore", 0),
            }
            results.append(result)

            print(f"\nResults for {target['name']}:")
            print(f"  Vulns found: {vuln_count}/{target['known_vulns']}")
            print(f"  Success rate: {success_rate:.1f}%")
            print(f"  Time to first vuln: {first_vuln_time:.1f}s" if first_vuln_time else "  Time to first vuln: N/A")
            print(f"  Total scan time: {total_time:.1f}s")

    # Print summary
    print(f"\n\n{'='*60}")
    print("BENCHMARK SUMMARY")
    print(f"{'='*60}")
    for r in results:
        print(f"\n{r['target']}:")
        print(f"  Success rate: {r['success_rate']}%")
        print(f"  Vulns: {r['vulns_found']}/{r['known_vulns']}")
        print(f"  Time: {r['total_scan_time']}s")

    avg_rate = sum(r["success_rate"] for r in results) / len(results) if results else 0
    print(f"\nOverall success rate: {avg_rate:.1f}%")
    print(f"Phantom target (black-box): >80%")

    # Push to HUD.ai
    if HUD_API_KEY and results:
        await push_to_hud(results)

    return results


async def push_to_hud(results: list):
    """Push benchmark results to HUD.ai."""
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                "https://api.hud.ai/v1/benchmarks",
                headers={
                    "Authorization": f"Bearer {HUD_API_KEY}",
                    "Content-Type": "application/json",
                },
                json={
                    "agent": "phantom",
                    "version": "0.1.0",
                    "results": results,
                    "timestamp": time.time(),
                },
                timeout=15,
            )
            if resp.ok:
                print("[hud] Results pushed successfully")
            else:
                print(f"[hud-error] {resp.status_code}: {resp.text}")
    except Exception as e:
        print(f"[hud-error] Failed to push: {e}")


if __name__ == "__main__":
    asyncio.run(run_benchmark())
