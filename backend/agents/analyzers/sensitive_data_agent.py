"""Sensitive Data Exposure Analyzer — probes for leaked files, configs, and documentation.

Only reports findings when actual sensitive content is confirmed in the response body.
Intentionally public files (robots.txt, swagger docs, package.json) are reported as
informational test results for Claude analysis but NOT as direct findings.
"""

from agents.analyzers.base_analyzer import BaseAnalyzer


class SensitiveDataAnalyzer(BaseAnalyzer):
    name = "Sensitive Data"
    category = "Sensitive Data"

    # (path, indicators_required, severity, vuln_type, is_truly_sensitive)
    # is_truly_sensitive=False means the file is commonly public and should only
    # be reported via Claude analysis, not as a direct finding.
    PROBE_PATHS = [
        # Config files — truly sensitive
        ("/.env", ["DB_", "API_KEY", "SECRET", "PASSWORD", "MONGO", "REDIS", "AWS_"], "critical", "Configuration File Exposure", True),
        ("/.env.local", ["DB_", "API_KEY", "SECRET", "PASSWORD"], "critical", "Configuration File Exposure", True),
        ("/.env.production", ["DB_", "API_KEY", "SECRET"], "critical", "Configuration File Exposure", True),
        ("/.env.backup", ["DB_", "API_KEY", "SECRET"], "critical", "Configuration File Exposure", True),
        ("/config.json", ["password", "secret", "apiKey", "token"], "high", "Configuration File Exposure", True),
        ("/config.yaml", ["password", "secret", "api_key"], "high", "Configuration File Exposure", True),
        ("/config.yml", ["password", "secret", "api_key"], "high", "Configuration File Exposure", True),
        ("/settings.json", ["password", "secret", "key"], "high", "Configuration File Exposure", True),
        # Git — truly sensitive
        ("/.git/config", ["[core]", "[remote", "url ="], "high", "Git Repository Exposure", True),
        ("/.git/HEAD", ["ref: refs/"], "high", "Git Repository Exposure", True),
        # Source maps — moderate sensitivity (leaks source code)
        ("/main.js.map", ["sourceContent", "mappings"], "medium", "Source Map Exposure", True),
        ("/app.js.map", ["sourceContent", "mappings"], "medium", "Source Map Exposure", True),
        ("/bundle.js.map", ["sourceContent", "mappings"], "medium", "Source Map Exposure", True),
        # Backup files — truly sensitive
        ("/backup.sql", ["CREATE TABLE", "INSERT INTO", "DROP TABLE"], "critical", "Database Dump Exposure", True),
        ("/dump.sql", ["CREATE TABLE", "INSERT INTO"], "critical", "Database Dump Exposure", True),
        ("/database.sql", ["CREATE TABLE", "INSERT INTO"], "critical", "Database Dump Exposure", True),
        ("/db.sql", ["CREATE TABLE"], "high", "Database Dump Exposure", True),
        ("/.DS_Store", ["\x00\x00\x00\x01Bud1"], "low", "Directory Listing Leak", True),
        # Cloud config — truly sensitive
        ("/.aws/credentials", ["aws_access_key", "aws_secret"], "critical", "Cloud Credentials Exposure", True),
        # Debug endpoints — truly sensitive
        ("/actuator/env", ["propertySources"], "high", "Debug Endpoint Exposure", True),
        ("/phpinfo.php", ["phpinfo", "PHP Version"], "high", "Debug Endpoint Exposure", True),
        ("/server-status", ["Apache Server Status"], "medium", "Debug Endpoint Exposure", True),
        ("/server-info", ["Apache Server Information"], "medium", "Debug Endpoint Exposure", True),
        ("/elmah.axd", ["Error Log"], "high", "Error Log Exposure", True),
        ("/error_log", ["PHP"], "medium", "Error Log Exposure", True),
        ("/errors.log", ["error", "exception"], "medium", "Error Log Exposure", True),
        # CI/CD — sensitive if exposed
        ("/.gitlab-ci.yml", ["stages", "script"], "medium", "CI/CD Configuration Exposure", True),
        ("/Jenkinsfile", ["pipeline"], "medium", "CI/CD Configuration Exposure", True),

        # Intentionally public / informational — NOT direct findings
        ("/.gitignore", [".env", "node_modules"], "info", "Informational", False),
        ("/package.json", ["dependencies", "scripts"], "info", "Informational", False),
        ("/composer.json", ["require"], "info", "Informational", False),
        ("/Gemfile", ["source", "gem"], "info", "Informational", False),
        ("/requirements.txt", ["=="], "info", "Informational", False),
        ("/swagger.json", ["swagger", "openapi", "paths"], "info", "Informational", False),
        ("/openapi.json", ["openapi", "paths"], "info", "Informational", False),
        ("/api-docs", ["swagger", "openapi"], "info", "Informational", False),
        ("/swagger-ui.html", ["swagger", "Swagger UI"], "info", "Informational", False),
        ("/swagger/", ["swagger"], "info", "Informational", False),
        ("/graphql", ["query", "__schema"], "info", "Informational", False),
        ("/graphiql", ["GraphiQL"], "info", "Informational", False),
        ("/robots.txt", ["Disallow", "Allow"], "info", "Informational", False),
        ("/sitemap.xml", ["<urlset", "<url>"], "info", "Informational", False),
        ("/crossdomain.xml", ["cross-domain-policy"], "info", "Informational", False),
        ("/.well-known/security.txt", ["Contact"], "info", "Informational", False),
        ("/humans.txt", [], "info", "Informational", False),
        ("/debug", ["debug", "trace"], "info", "Informational", False),
        ("/trace", ["trace"], "info", "Informational", False),
        ("/actuator", ["actuator", "health", "beans"], "info", "Informational", False),
        ("/actuator/health", ["status"], "info", "Informational", False),
        ("/_debug", ["debug"], "info", "Informational", False),
        ("/admin", [], "info", "Informational", False),
        ("/admin/", [], "info", "Informational", False),
        ("/administrator", [], "info", "Informational", False),
        ("/wp-admin", [], "info", "Informational", False),
        ("/wp-login.php", ["wp-login"], "info", "Informational", False),
        ("/firebase.json", ["hosting", "firestore"], "info", "Informational", False),
        ("/cloudbuild.yaml", ["steps"], "info", "Informational", False),
        ("/docker-compose.yml", ["services", "image"], "info", "Informational", False),
        ("/Dockerfile", ["FROM", "RUN"], "info", "Informational", False),
        ("/.github/workflows/", ["on:", "jobs:"], "info", "Informational", False),
    ]

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client(follow_redirects=False)
        test_results = []

        try:
            for probe_path, indicators, severity, vuln_type, is_sensitive in self.PROBE_PATHS:
                full_url = self.build_url(target_url, probe_path)
                await self.emit_attempt(scan_id, probe_path, "GET", "Sensitive Data", probe_path)

                resp = await self.safe_get(client, full_url)
                if not resp:
                    continue

                body = resp.text
                body_lower = body.lower()

                test_results.append({
                    "endpoint": probe_path, "method": "GET",
                    "payload": probe_path,
                    "status": resp.status_code,
                    "body_snippet": body[:500],
                    "content_type": resp.headers.get("content-type", ""),
                    "content_length": len(body),
                })

                # Skip non-200 or very small responses (likely error pages)
                if resp.status_code != 200 or len(body) < 10:
                    continue

                # Check for specific indicators
                if indicators:
                    matched = [ind for ind in indicators if ind.lower() in body_lower]
                    if not matched:
                        continue
                else:
                    matched = []

                # Only create direct findings for truly sensitive files
                # Informational items are left for Claude analysis
                if not is_sensitive:
                    continue

                if indicators and matched:
                    proof = f"File accessible (HTTP 200, {len(body)} bytes). Matched indicators: {', '.join(matched[:3])}"
                else:
                    proof = f"Sensitive file accessible without authentication (HTTP 200, {len(body)} bytes)"

                await self.add_finding(state, vuln_type, severity,
                    probe_path, "GET", probe_path, proof, "CWE-538", email)

            # Claude analysis reviews ALL test results including informational items
            # and may promote genuinely concerning ones to findings
            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
