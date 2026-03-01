"""Sensitive Data Exposure Analyzer — probes for leaked files, configs, and documentation."""

from agents.analyzers.base_analyzer import BaseAnalyzer


class SensitiveDataAnalyzer(BaseAnalyzer):
    name = "Sensitive Data"
    category = "Sensitive Data"

    PROBE_PATHS = [
        # Config files
        ("/.env", ["DB_", "API_KEY", "SECRET", "PASSWORD", "MONGO", "REDIS", "AWS_"]),
        ("/.env.local", ["DB_", "API_KEY", "SECRET", "PASSWORD"]),
        ("/.env.production", ["DB_", "API_KEY", "SECRET"]),
        ("/.env.backup", ["DB_", "API_KEY", "SECRET"]),
        ("/config.json", ["password", "secret", "apiKey", "token"]),
        ("/config.yaml", ["password", "secret", "api_key"]),
        ("/config.yml", ["password", "secret", "api_key"]),
        ("/settings.json", ["password", "secret", "key"]),
        # Git
        ("/.git/config", ["[core]", "[remote", "url ="]),
        ("/.git/HEAD", ["ref: refs/"]),
        ("/.gitignore", [".env", "node_modules"]),
        # Source maps & debug
        ("/main.js.map", ["sourceContent", "mappings"]),
        ("/app.js.map", ["sourceContent", "mappings"]),
        ("/bundle.js.map", ["sourceContent", "mappings"]),
        # Backup files
        ("/backup.sql", ["CREATE TABLE", "INSERT INTO", "DROP TABLE"]),
        ("/dump.sql", ["CREATE TABLE", "INSERT INTO"]),
        ("/database.sql", ["CREATE TABLE", "INSERT INTO"]),
        ("/db.sql", ["CREATE TABLE"]),
        ("/.DS_Store", ["\x00\x00\x00\x01Bud1"]),
        # Package files
        ("/package.json", ["dependencies", "scripts"]),
        ("/composer.json", ["require"]),
        ("/Gemfile", ["source", "gem"]),
        ("/requirements.txt", ["=="]),
        # API documentation
        ("/swagger.json", ["swagger", "openapi", "paths"]),
        ("/openapi.json", ["openapi", "paths"]),
        ("/api-docs", ["swagger", "openapi"]),
        ("/swagger-ui.html", ["swagger", "Swagger UI"]),
        ("/swagger/", ["swagger"]),
        ("/graphql", ["query", "__schema"]),
        ("/graphiql", ["GraphiQL"]),
        # Debug endpoints
        ("/debug", ["debug", "trace"]),
        ("/trace", ["trace"]),
        ("/actuator", ["actuator", "health", "beans"]),
        ("/actuator/env", ["propertySources"]),
        ("/actuator/health", ["status"]),
        ("/_debug", ["debug"]),
        ("/phpinfo.php", ["phpinfo", "PHP Version"]),
        ("/server-status", ["Apache Server Status"]),
        ("/server-info", ["Apache Server Information"]),
        # Admin panels
        ("/admin", []),
        ("/admin/", []),
        ("/administrator", []),
        ("/wp-admin", []),
        ("/wp-login.php", ["wp-login"]),
        # Error pages with info
        ("/elmah.axd", ["Error Log"]),
        ("/error_log", ["PHP"]),
        ("/errors.log", ["error", "exception"]),
        # Cloud config
        ("/.aws/credentials", ["aws_access_key", "aws_secret"]),
        ("/firebase.json", ["hosting", "firestore"]),
        ("/cloudbuild.yaml", ["steps"]),
        # Docker
        ("/docker-compose.yml", ["services", "image"]),
        ("/Dockerfile", ["FROM", "RUN"]),
        # CI/CD
        ("/.github/workflows/", ["on:", "jobs:"]),
        ("/.gitlab-ci.yml", ["stages", "script"]),
        ("/Jenkinsfile", ["pipeline"]),
        # Misc
        ("/robots.txt", ["Disallow", "Allow"]),
        ("/sitemap.xml", ["<urlset", "<url>"]),
        ("/crossdomain.xml", ["cross-domain-policy"]),
        ("/.well-known/security.txt", ["Contact"]),
        ("/humans.txt", []),
    ]

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client(follow_redirects=False)
        test_results = []

        try:
            for probe_path, indicators in self.PROBE_PATHS:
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
                    # No specific indicators — just check it's accessible
                    if resp.status_code != 200:
                        continue

                # Determine severity based on what was found
                severity = "medium"
                vuln_type = "Sensitive Data Exposure"

                if any(p in probe_path for p in [".env", "credentials", "config"]):
                    severity = "critical"
                    vuln_type = "Configuration File Exposure"
                elif ".git" in probe_path:
                    severity = "high"
                    vuln_type = "Git Repository Exposure"
                elif ".sql" in probe_path or "dump" in probe_path:
                    severity = "critical"
                    vuln_type = "Database Dump Exposure"
                elif "swagger" in probe_path or "openapi" in probe_path or "api-docs" in probe_path:
                    severity = "medium"
                    vuln_type = "API Documentation Exposure"
                elif ".map" in probe_path:
                    severity = "medium"
                    vuln_type = "Source Map Exposure"
                elif "actuator" in probe_path or "phpinfo" in probe_path:
                    severity = "high"
                    vuln_type = "Debug Endpoint Exposure"
                elif "admin" in probe_path:
                    severity = "medium"
                    vuln_type = "Admin Panel Accessible"
                elif "docker" in probe_path.lower() or "Dockerfile" in probe_path:
                    severity = "medium"
                    vuln_type = "Docker Configuration Exposure"

                if indicators:
                    proof = f"File accessible (HTTP 200, {len(body)} bytes). Matched indicators: {', '.join(matched[:3])}"
                else:
                    proof = f"Resource accessible without authentication (HTTP 200, {len(body)} bytes)"

                await self.add_finding(state, vuln_type, severity,
                    probe_path, "GET", probe_path, proof, "CWE-538", email)

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
