"""Visual Evidence Generator — reproduces confirmed exploits through an isolated Playwright subprocess.

Launches evidence_worker.py as a standalone process. Runs subprocess.Popen
in a thread pool to prevent macOS fork-safety crashes (SIGSEGV from forking
within a multi-threaded asyncio runtime).
"""

import asyncio
import json
import os
import subprocess
import sys
import time
import traceback
from pathlib import Path

from engine.realtime_publisher import broadcast_event

PROOF_DIR = Path(__file__).parent / "proofs"
MAX_PROOFS = int(os.getenv("PROOF_MAX_VULNS", "5"))
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Check if Playwright is importable (for the skip check)
try:
    import playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

WORKER_SCRIPT = Path(__file__).parent / "evidence_worker.py"


def _run_worker_sync(input_json: str, timeout: int) -> tuple[int, str, str]:
    """Execute the evidence worker as a blocking subprocess. Invoked from a thread pool."""
    env = os.environ.copy()
    # macOS fork safety workaround — prevents SIGSEGV when Playwright forks
    env["OBJC_DISABLE_INITIALIZE_FORK_SAFETY"] = "YES"

    proc = subprocess.Popen(
        [sys.executable, str(WORKER_SCRIPT)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        close_fds=True,
    )
    try:
        stdout, stderr = proc.communicate(input=input_json.encode(), timeout=timeout)
        return proc.returncode, stdout.decode(), stderr.decode()
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        return -1, "", "timeout"


class EvidenceCollector:
    """Creates visual evidence artifacts for verified issues via a Playwright subprocess."""

    def __init__(self, scan_id: str, target_url: str):
        self.scan_id = scan_id
        self.target_url = target_url
        self.proof_dir = PROOF_DIR / scan_id
        self.proof_dir.mkdir(parents=True, exist_ok=True)

    async def generate_proofs(self, vulns: list[dict]) -> list[dict]:
        """Produce evidence artifacts for the highest-severity issues. Returns enriched issue records."""
        if not PLAYWRIGHT_AVAILABLE:
            print("[evidence-collector] Playwright not installed, skipping evidence generation")
            return vulns

        if not WORKER_SCRIPT.exists():
            print("[evidence-collector] evidence_worker.py not found, skipping")
            return vulns

        # Sort by severity, take top MAX_PROOFS
        proof_eligible = [v for v in vulns if v.get("severity") in ("critical", "high")]
        if not proof_eligible:
            proof_eligible = sorted(vulns, key=lambda v: SEVERITY_ORDER.get(v.get("severity", "low"), 3))
        targets = proof_eligible[:MAX_PROOFS]

        # Build input payload for the worker
        input_data = {
            "scan_id": self.scan_id,
            "target_url": self.target_url,
            "vulns": targets,
            "proof_dir": str(self.proof_dir),
        }
        input_json = json.dumps(input_data)
        total_timeout = 30 * len(targets) + 30  # 30s per issue + 30s buffer

        # Run subprocess in a thread pool to avoid asyncio fork issues
        print(f"[evidence-collector] Spawning evidence worker for {len(targets)} issues...")
        try:
            returncode, stdout, stderr = await asyncio.get_event_loop().run_in_executor(
                None, _run_worker_sync, input_json, total_timeout
            )

            # Log stderr (worker debug output)
            if stderr and stderr != "timeout":
                for line in stderr.strip().split("\n"):
                    if line:
                        print(f"  {line}")

            if stderr == "timeout":
                print(f"[evidence-collector] Worker process timed out after {total_timeout}s")
                return vulns

            if returncode != 0:
                print(f"[evidence-collector] Worker exited with code {returncode}")
                return vulns

            # Parse results from stdout
            if not stdout.strip():
                print("[evidence-collector] Worker returned empty output")
                return vulns

            output = json.loads(stdout)
            results = output.get("results", {})

        except Exception as e:
            print(f"[evidence-collector] Worker process error: {e}")
            traceback.print_exc()
            return vulns

        # Merge evidence results back into the full issue list
        enriched = []
        proven_count = 0
        for v in vulns:
            key = f"{v.get('endpoint', '')}:{v.get('vulnType', '')}"
            if key in results:
                merged = {**v, **results[key]}
                enriched.append(merged)
                if merged.get("proof_verified"):
                    proven_count += 1
            else:
                enriched.append(v)

        print(f"[evidence-collector] Done. {proven_count}/{len(targets)} issues visually verified.")
        return enriched
