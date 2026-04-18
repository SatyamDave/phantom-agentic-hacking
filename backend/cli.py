"""CLI Interface for Phantom Pentesting Platform.

Provides CLI + API parity for:
- Running scans
- Retrieving results
- Managing targets
- Viewing reports
"""

import asyncio
import sys
import argparse
import json
from datetime import datetime
from pathlib import Path


async def run_scan_cli(target_url: str, email: str = None):
    """Run a scan from CLI."""
    from engine.coordinator import run_assessment
    import uuid

    assessment_id = f"cli-{uuid.uuid4().hex[:8]}"
    print(f"[+] Starting scan {assessment_id} against {target_url}...")

    result = await run_assessment(assessment_id, target_url, email or "")

    print(f"\n[✓] Scan complete!")
    print(f"    Vulns found: {result.get('vulnCount', 0)}")
    print(f"    Risk score: {result.get('riskScore', 0)}/100")

    return result


async def get_scan_results(scan_id: str):
    """Get scan results from CLI."""
    from engine.realtime_publisher import get_scan_record
    from engine.context_store import knowledge_store

    # Get from database
    record = await get_scan_record(scan_id)
    if record:
        print(json.dumps(record, indent=2))
    else:
        # Try context store
        history = await knowledge_store.load_target_profile(
            record.get("target_url", "")
        )
        if history:
            print(json.dumps(history, indent=2))
        else:
            print(f"[!] Scan {scan_id} not found")
            return None

    return record


async def list_scans():
    """List all scans."""
    from engine.realtime_publisher import list_scan_records

    scans = await list_scan_records()
    print(f"Total scans: {len(scans)}")
    print("")
    print(f"{'ID':<20} {'Target':<30} {'Status':<12} {'Vulns':<6} {'Score':<6}")
    print("-" * 74)

    for scan in scans:
        print(
            f"{scan.get('scan_id', '')[:20]:<20} "
            f"{scan.get('target_url', '')[:30]:<30} "
            f"{scan.get('status', 'unknown'):<12} "
            f"{scan.get('issue_count', 0):<6} "
            f"{scan.get('risk_score', 0):<6}"
        )


async def export_report(scan_id: str, format: str = "markdown"):
    """Export report in various formats."""
    from engine.reporting import _generate_report
    from engine.surface_mapper import ExposureMap
    from engine.assessment_state import AssessmentContext

    # Get scan data
    record = await get_scan_results(scan_id)
    if not record:
        print(f"[!] Cannot export: scan {scan_id} not found")
        return

    # Build report
    target_url = record.get("target_url", "")
    exposure_map = ExposureMap()  # Would load from record
    state = AssessmentContext(scan_id, target_url)

    # Load findings
    if record.get("findings"):
        state.validated_issues = record.get("findings")

    report = await _generate_report(
        target_url, exposure_map, state, record.get("started_at", 0)
    )

    # Output
    if format == "json":
        data = {
            "scan_id": scan_id,
            "target": target_url,
            "report": report,
        }
        print(json.dumps(data, indent=2))
    else:
        print(report)


def main():
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description="Phantom - Autonomous Black-Box Pentesting Platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  phantom scan https://example.com                    Run a scan
  phantom scan https://example.com -e user@mail.com  Run and email report
  phantom results scan-123                       Get scan results
  phantom list                                    List all scans
  phantom report scan-123 -f json                Export report as JSON
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Run a vulnerability scan")
    scan_parser.add_argument("target", help="Target URL")
    scan_parser.add_argument("-e", "--email", help="Email for report delivery")
    scan_parser.add_argument("--scan-id", help="Custom scan ID")

    # Results command
    results_parser = subparsers.add_parser("results", help="Get scan results")
    results_parser.add_argument("scan_id", help="Scan ID")

    # List command
    subparsers.add_parser("list", help="List all scans")

    # Report command
    report_parser = subparsers.add_parser("report", help="Export report")
    report_parser.add_argument("scan_id", help="Scan ID")
    report_parser.add_argument(
        "-f", "--format", choices=["markdown", "json"], default="markdown"
    )

    # Target management
    target_parser = subparsers.add_parser("targets", help="List known targets")
    target_parser.add_argument(
        "--history", action="store_true", help="Show scan history"
    )

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return

    try:
        if args.command == "scan":
            result = asyncio.run(run_scan_cli(args.target, args.email))
        elif args.command == "results":
            asyncio.run(get_scan_results(args.scan_id))
        elif args.command == "list":
            asyncio.run(list_scans())
        elif args.command == "report":
            asyncio.run(export_report(args.scan_id, args.format))
        else:
            parser.print_help()
    except KeyboardInterrupt:
        print("\n[!] Interrupted")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
