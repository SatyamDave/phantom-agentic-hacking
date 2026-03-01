"""Seed demo data for Supermemory 'previous scan' demo moment.

Run this before the demo to set up the continuous security story.
"""

import asyncio
import time
from datetime import datetime, timedelta

from convex_client import emit_scan_event, create_scan_record, update_scan_record

DEMO_SCAN_ID = "demo-seed-001"
DEMO_TARGET = "http://localhost:3000"


async def seed_demo_data():
    """Seed a fake 'previous scan' and create replay events."""

    print("Seeding demo data...")

    # Create the scan record
    await create_scan_record(DEMO_SCAN_ID, DEMO_TARGET)

    base_ts = time.time() * 1000

    # Simulate a full scan timeline
    events = [
        (0, "agent_thought", {"thought": "Starting black-box reconnaissance of http://localhost:3000"}),
        (1, "agent_thought", {"thought": "Loading previous scan context from Supermemory..."}),
        (2, "agent_thought", {"thought": "No previous scan data. Fresh target."}),
        (3, "agent_thought", {"thought": "Starting HTTP-based reconnaissance..."}),
        (5, "endpoint_discovered", {"path": "/", "method": "GET", "status": "discovered"}),
        (6, "endpoint_discovered", {"path": "/login", "method": "GET", "status": "discovered"}),
        (7, "endpoint_discovered", {"path": "/register", "method": "GET", "status": "discovered"}),
        (8, "endpoint_discovered", {"path": "/api", "method": "GET", "status": "discovered"}),
        (10, "endpoint_discovered", {"path": "/api/Products", "method": "GET", "status": "discovered"}),
        (11, "endpoint_discovered", {"path": "/api/Challenges", "method": "GET", "status": "discovered"}),
        (12, "endpoint_discovered", {"path": "/api/Users", "method": "GET", "status": "discovered"}),
        (14, "endpoint_discovered", {"path": "/api/Quantitys", "method": "GET", "status": "discovered"}),
        (15, "endpoint_discovered", {"path": "/api/BasketItems", "method": "GET", "status": "discovered"}),
        (16, "endpoint_discovered", {"path": "/rest/user/login", "method": "POST", "status": "discovered"}),
        (17, "endpoint_discovered", {"path": "/rest/user/whoami", "method": "GET", "status": "discovered"}),
        (18, "endpoint_discovered", {"path": "/api/SecurityQuestions", "method": "GET", "status": "discovered"}),
        (20, "agent_thought", {"thought": "Recon complete. 12 endpoints, 2 forms, 5 API routes discovered."}),
        (22, "agent_thought", {"thought": "Starting parallel vulnerability analysis..."}),

        # Exploit attempts
        (25, "exploit_attempt", {"endpoint": "/rest/user/login", "method": "POST", "vulnType": "sql_injection", "payload": "' OR '1'='1"}),
        (27, "exploit_attempt", {"endpoint": "/rest/user/login", "method": "POST", "vulnType": "sql_injection", "payload": "' OR 1=1--", "statusCode": 200}),

        # First vuln!
        (30, "vuln_confirmed", {
            "vulnType": "Authentication Bypass (SQLi)",
            "severity": "critical",
            "endpoint": "/rest/user/login",
            "method": "POST",
            "payload": "' OR 1=1--",
            "proof": "HTTP 200 with auth token in response",
            "cwe": "CWE-89",
        }),
        (30, "risk_score_update", {"score": 20}),

        # More exploit attempts
        (33, "exploit_attempt", {"endpoint": "/api/Users", "method": "GET", "vulnType": "IDOR", "payload": "ID=1"}),
        (35, "vuln_confirmed", {
            "vulnType": "IDOR",
            "severity": "high",
            "endpoint": "/api/Users/{id}",
            "method": "GET",
            "payload": "Accessing user data with ID=1",
            "proof": "User data accessible without authorization",
            "cwe": "CWE-639",
        }),
        (35, "risk_score_update", {"score": 30}),

        (38, "exploit_attempt", {"endpoint": "/rest/user/login", "method": "POST", "vulnType": "weak_credentials", "payload": '{"email":"admin@admin.com","password":"admin123"}'}),
        (40, "vuln_confirmed", {
            "vulnType": "Weak Credentials",
            "severity": "high",
            "endpoint": "/rest/user/login",
            "method": "POST",
            "payload": '{"email":"admin@admin.com","password":"admin123"}',
            "proof": "Login succeeded with admin@admin.com:admin123",
            "cwe": "CWE-521",
        }),
        (40, "risk_score_update", {"score": 40}),

        (43, "exploit_attempt", {"endpoint": "/rest/user/login", "method": "POST", "vulnType": "brute_force", "payload": "10+ rapid login attempts"}),
        (45, "vuln_confirmed", {
            "vulnType": "Missing Rate Limiting",
            "severity": "medium",
            "endpoint": "/rest/user/login",
            "method": "POST",
            "payload": "10+ rapid login attempts",
            "proof": "No rate limiting after 10 rapid requests",
            "cwe": "CWE-307",
        }),
        (45, "risk_score_update", {"score": 45}),

        (48, "exploit_attempt", {"endpoint": "/api/Products/1", "method": "GET", "vulnType": "XSS", "payload": '<script>alert("xss")</script>'}),
        (50, "exploit_attempt", {"endpoint": "/", "method": "GET", "vulnType": "XSS", "payload": '"><img src=x onerror=alert(1)>'}),
        (52, "vuln_confirmed", {
            "vulnType": "Reflected XSS",
            "severity": "high",
            "endpoint": "/",
            "method": "GET",
            "payload": '"><img src=x onerror=alert(1)>',
            "proof": "Payload reflected unescaped in response",
            "cwe": "CWE-79",
        }),
        (52, "risk_score_update", {"score": 55}),

        (55, "exploit_attempt", {"endpoint": "/api/Products", "method": "GET", "vulnType": "SSRF", "payload": "http://169.254.169.254/latest/meta-data/"}),

        (58, "agent_thought", {"thought": "Generating report. 5 vulnerabilities confirmed."}),
        (60, "scan_complete", {"vulnCount": 5, "riskScore": 55, "duration": 60, "endpointsDiscovered": 12}),
    ]

    for delay_s, event_type, payload in events:
        ts = base_ts + (delay_s * 1000)
        await emit_scan_event(DEMO_SCAN_ID, event_type, payload, ts)
        print(f"  [{delay_s:3d}s] {event_type}: {str(payload)[:80]}")

    # Update scan record
    await update_scan_record(DEMO_SCAN_ID, status="complete", riskScore=55, vulnCount=5)

    print(f"\nDemo data seeded!")
    print(f"Replay URL: http://localhost:5173/?replay=true&scanId={DEMO_SCAN_ID}")


if __name__ == "__main__":
    asyncio.run(seed_demo_data())
