"""Black-box surface mapping module — Browser Use driven exposure map generation.

Employs a browser-driven crawl to identify endpoints, forms, authentication workflows,
and API routes through direct interaction with the running application. No access to source code required.
"""

import os
import re
import json
import time
import asyncio
import httpx
from urllib.parse import urlparse, urljoin
from dataclasses import dataclass, field
from typing import Optional

from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(__file__), '..', '..', '.env'))

from engine.realtime_publisher import broadcast_event
from engine.context_store import HistoricalProfile

BROWSER_USE_API_KEY = os.getenv("BROWSER_USE_API_KEY", "")


@dataclass
class ExposureMap:
    endpoints: list = field(default_factory=list)
    forms: list = field(default_factory=list)
    auth_flows: list = field(default_factory=list)
    api_routes: list = field(default_factory=list)
    tech_stack: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    subdomains: list = field(default_factory=list)
    endpoint_headers: dict = field(default_factory=dict)  # {path: {header: value}}
    _seen_paths: set = field(default_factory=set, repr=False)

    def add_endpoint(self, ep: dict) -> bool:
        """Register an endpoint; returns True if it was not previously seen."""
        key = f"{ep.get('method','GET')}:{ep.get('path','/')}"
        if key in self._seen_paths:
            return False
        self._seen_paths.add(key)
        self.endpoints.append(ep)
        return True


async def map_target_surface(
    url: str,
    assessment_id: str,
    history: Optional[HistoricalProfile] = None,
) -> ExposureMap:
    """Perform black-box surface mapping. Leverages Browser Use Cloud API with HTTP crawl as fallback."""
    # Prepend protocol if missing
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    await broadcast_event(assessment_id, "agent_thought", {
        "thought": f"Starting black-box surface mapping of {url}"
    }, time.time() * 1000)

    if history and history.validated_issues:
        await broadcast_event(assessment_id, "agent_thought", {
            "thought": f"Loading history: {len(history.validated_issues)} previous issues, "
                       f"{len(history.clean_endpoints)} clean endpoints"
        }, time.time() * 1000)

    # Run HTTP crawl and subdomain discovery in parallel
    http_result, subdomain_result = await asyncio.gather(
        _http_crawl(url, assessment_id),
        _enumerate_subdomains(url, assessment_id),
        return_exceptions=True,
    )

    # Consolidate results into a single map
    merged = ExposureMap()

    async def _merge_map(result):
        if isinstance(result, Exception):
            print(f"[mapper-error] {result}", flush=True)
            return
        if isinstance(result, ExposureMap):
            for ep in result.endpoints:
                if merged.add_endpoint(ep):
                    await broadcast_event(assessment_id, "endpoint_discovered", ep, time.time() * 1000)
            merged.forms.extend(result.forms)
            merged.auth_flows.extend(result.auth_flows)
            merged.api_routes.extend(result.api_routes)
            if result.tech_stack:
                merged.tech_stack.update(result.tech_stack)
            if result.cookies:
                merged.cookies.update(result.cookies)
            if result.headers:
                merged.headers.update(result.headers)
            if result.subdomains:
                merged.subdomains.extend(result.subdomains)
            if result.endpoint_headers:
                merged.endpoint_headers.update(result.endpoint_headers)

    await _merge_map(http_result)

    # Incorporate subdomain discoveries
    if isinstance(subdomain_result, list):
        merged.subdomains.extend(subdomain_result)
    elif isinstance(subdomain_result, ExposureMap):
        await _merge_map(subdomain_result)

    # Launch Browser Use asynchronously — its findings will supplement the map
    browser_task = None
    if BROWSER_USE_API_KEY:
        browser_task = asyncio.create_task(_browser_use_crawl(url, assessment_id, history))

        # Allow Browser Use a maximum of 60 seconds; continue with HTTP results if it exceeds that
        try:
            bu_result = await asyncio.wait_for(browser_task, timeout=60)
            await _merge_map(bu_result)
        except asyncio.TimeoutError:
            await broadcast_event(assessment_id, "agent_thought", {
                "thought": "Browser worker still running — proceeding with HTTP crawl results"
            }, time.time() * 1000)
        except Exception as e:
            pass

    await broadcast_event(assessment_id, "agent_thought", {
        "thought": f"Surface mapping complete: {len(merged.endpoints)} endpoints, "
                   f"{len(merged.forms)} forms, {len(merged.api_routes)} API routes, "
                   f"{len(merged.subdomains)} subdomains"
    }, time.time() * 1000)

    return merged


async def _probe_subdomain(client: httpx.AsyncClient, subdomain: str, base_domain: str, scheme: str) -> dict | None:
    """Check whether a single subdomain is reachable via a HEAD request."""
    url = f"{scheme}://{subdomain}.{base_domain}"
    try:
        resp = await client.head(url, timeout=5)
        headers = dict(resp.headers)
        return {
            "subdomain": f"{subdomain}.{base_domain}",
            "url": url,
            "alive": True,
            "statusCode": resp.status_code,
            "headers": headers,
        }
    except Exception:
        return None


async def _enumerate_subdomains(url: str, assessment_id: str) -> list:
    """Discover common subdomains by issuing concurrent HEAD requests."""
    parsed = urlparse(url)
    base_domain = parsed.hostname or ""
    scheme = parsed.scheme or "https"

    # Bail out for IPs or domains that are already subdomains
    if not base_domain or base_domain.count('.') < 1:
        return []
    # Skip subdomain enumeration for IP addresses
    if re.match(r'^\d+\.\d+\.\d+\.\d+$', base_domain):
        return []

    prefixes = [
        "api", "cloud", "docs", "admin", "status", "staging", "dev", "app",
        "auth", "dashboard", "portal", "mail", "blog", "cdn", "assets",
        "beta", "test", "sandbox", "internal", "monitor",
    ]

    await broadcast_event(assessment_id, "agent_thought", {
        "thought": f"Enumerating {len(prefixes)} common subdomains of {base_domain}..."
    }, time.time() * 1000)

    alive = []
    async with httpx.AsyncClient(follow_redirects=True, verify=False,
                                   headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:
        # Test in groups of 10
        for i in range(0, len(prefixes), 10):
            batch = prefixes[i:i+10]
            tasks = [_probe_subdomain(client, prefix, base_domain, scheme) for prefix in batch]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in results:
                if isinstance(r, dict) and r is not None:
                    alive.append(r)
                    await broadcast_event(assessment_id, "endpoint_discovered", {
                        "path": r["subdomain"],
                        "method": "HEAD",
                        "status": "discovered",
                        "statusCode": r["statusCode"],
                        "source": "subdomain",
                    }, time.time() * 1000)

    if alive:
        await broadcast_event(assessment_id, "agent_thought", {
            "thought": f"Found {len(alive)} live subdomains: {', '.join(r['subdomain'] for r in alive[:5])}"
                       f"{'...' if len(alive) > 5 else ''}"
        }, time.time() * 1000)

    return alive


async def _browser_use_crawl(
    url: str,
    assessment_id: str,
    history: Optional[HistoricalProfile] = None,
) -> ExposureMap:
    """Explore the target application via the Browser Use Cloud API."""

    history_prompt = ""
    if history:
        history_prompt = f"\n\nPrevious assessment context:\n{history.to_prompt_context()}\n"

    task_prompt = f"""You are a security surface mapping agent. Thoroughly explore this web application and map its exposure surface.

Target URL: {url}
{history_prompt}

Instructions:
1. Navigate to {url}
2. Click through EVERY visible link, button, menu item, and navigation element
3. Look for and interact with ALL forms (login, registration, search, contact, etc.)
4. Note any API endpoints you discover from network requests (XHR/fetch)
5. Check for admin panels, hidden routes, API documentation pages
6. Look at cookies, response headers, and error pages for tech stack clues
7. Try common paths: /api, /admin, /login, /register, /docs, /swagger, /graphql
8. For each form found, note the action URL, method, and all input field names/types

Return a JSON object with this exact structure:
{{
  "endpoints": [
    {{"path": "/path", "method": "GET", "params": [], "authRequired": false, "contentType": "text/html", "source": "crawl"}}
  ],
  "forms": [
    {{"action": "/action", "method": "POST", "fields": [{{"name": "field", "type": "text"}}], "pageUrl": "/page"}}
  ],
  "authFlows": [
    {{"type": "login", "endpoint": "/path", "fields": ["email", "password"]}}
  ],
  "apiRoutes": [
    {{"method": "GET", "path": "/api/v1/resource", "params": []}}
  ],
  "techStack": {{"server": "nginx", "frontend": "React"}},
  "cookies": {{"name": "value"}},
  "headers": {{"X-Header": "value"}}
}}

Be thorough. Click everything. Map everything."""

    await broadcast_event(assessment_id, "agent_thought", {
        "thought": "Launching Browser Use cloud worker for deep crawl..."
    }, time.time() * 1000)

    BU_BASE = "https://api.browser-use.com/api/v2"
    bu_headers = {
        "X-Browser-Use-API-Key": BROWSER_USE_API_KEY,
        "Content-Type": "application/json",
    }

    async with httpx.AsyncClient(timeout=30) as client:
        try:
            resp = await client.post(
                f"{BU_BASE}/tasks",
                headers=bu_headers,
                json={
                    "task": task_prompt,
                },
            )
            resp.raise_for_status()
            task_data = resp.json()
            task_id = task_data.get("id") or task_data.get("task_id")

            if not task_id:
                print(f"[browser-use] No task ID returned: {task_data}")
                return ExposureMap()

            await broadcast_event(assessment_id, "agent_thought", {
                "thought": f"Browser Use task started (ID: {task_id}). Crawling..."
            }, time.time() * 1000)

            # Wait for task to finish by polling status
            last_step_count = 0
            for poll_i in range(180):  # Max 15 minutes
                await asyncio.sleep(5)

                try:
                    status_resp = await client.get(
                        f"{BU_BASE}/tasks/{task_id}",
                        headers=bu_headers,
                        timeout=15,
                    )
                    status_resp.raise_for_status()
                    status_data = status_resp.json()
                except Exception as e:
                    print(f"[browser-use] Poll error: {e}")
                    continue

                status = status_data.get("status", "")

                # Relay per-step screenshots and worker reasoning (BU v2: steps[].screenshotUrl)
                steps = status_data.get("steps", []) or status_data.get("logs", [])
                if len(steps) > last_step_count:
                    for step in steps[last_step_count:]:
                        screenshot_url = (
                            step.get("screenshotUrl")
                            or step.get("screenshot_url")
                            or step.get("screenshot")
                        )
                        if screenshot_url:
                            await broadcast_event(assessment_id, "screenshot", {
                                "url": screenshot_url,
                                "step": last_step_count + 1,
                            }, time.time() * 1000)

                        thought = (
                            step.get("nextGoal")
                            or step.get("text")
                            or step.get("action")
                            or step.get("message")
                            or step.get("output", "")
                        )
                        if thought:
                            await broadcast_event(assessment_id, "agent_thought", {
                                "thought": f"[Browser] {str(thought)[:200]}"
                            }, time.time() * 1000)
                    last_step_count = len(steps)

                if status in ("finished", "completed", "done"):
                    output = (status_data.get("output", "")
                              or status_data.get("result", "")
                              or status_data.get("final_result", ""))
                    await broadcast_event(assessment_id, "agent_thought", {
                        "thought": "Browser Use crawl completed. Parsing results..."
                    }, time.time() * 1000)
                    return _parse_browser_output(output)
                elif status in ("failed", "error", "stopped"):
                    error = status_data.get("error", "unknown error")
                    print(f"[browser-use] Task failed: {error}")
                    await broadcast_event(assessment_id, "agent_thought", {
                        "thought": f"Browser Use task ended ({status}): {str(error)[:100]}"
                    }, time.time() * 1000)
                    return ExposureMap()

            print("[browser-use] Task timed out after 15 minutes")
            return ExposureMap()

        except Exception as e:
            print(f"[browser-use-error] {e}")
            await broadcast_event(assessment_id, "agent_thought", {
                "thought": f"Browser Use error: {e}. Continuing with HTTP crawl."
            }, time.time() * 1000)
            return ExposureMap()


def _parse_browser_output(output: str) -> ExposureMap:
    """Convert raw Browser Use output into a structured ExposureMap object."""
    surface = ExposureMap()
    if not output:
        return surface

    try:
        json_start = output.find("{")
        json_end = output.rfind("}") + 1
        if json_start >= 0 and json_end > json_start:
            data = json.loads(output[json_start:json_end])
            for ep in data.get("endpoints", []):
                surface.add_endpoint(ep)
            surface.forms = data.get("forms", [])
            surface.auth_flows = data.get("authFlows", [])
            surface.api_routes = data.get("apiRoutes", [])
            surface.tech_stack = data.get("techStack", {})
            surface.cookies = data.get("cookies", {})
            surface.headers = data.get("headers", {})
    except (json.JSONDecodeError, KeyError) as e:
        print(f"[mapper-parse-error] Failed to parse Browser Use output: {e}")
        print(f"[mapper-parse-error] Raw output: {output[:500]}")

    return surface


async def _http_crawl(url: str, assessment_id: str) -> ExposureMap:
    """HTTP-driven crawl — uses direct requests to map available endpoints."""
    surface = ExposureMap()
    visited = set()
    to_visit = [url]
    base = urlparse(url)

    await broadcast_event(assessment_id, "agent_thought", {
        "thought": "Starting HTTP-based crawl..."
    }, time.time() * 1000)

    async with httpx.AsyncClient(
        follow_redirects=True,
        timeout=15,
        headers={"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Phantom/1.0"}
    ) as client:

        # Phase 1: Traverse the site starting from the root URL
        while to_visit and len(visited) < 100:
            current_url = to_visit.pop(0)
            if current_url in visited:
                continue
            visited.add(current_url)

            try:
                resp = await client.get(current_url)
            except Exception as e:
                print(f"[http-crawl] Error fetching {current_url}: {e}", flush=True)
                continue

            body = resp.text
            parsed = urlparse(current_url)
            path = parsed.path or "/"

            ep = {
                "path": path,
                "method": "GET",
                "params": [],
                "authRequired": resp.status_code in (401, 403),
                "contentType": resp.headers.get("content-type", ""),
                "statusCode": resp.status_code,
                "source": "crawl",
            }
            if surface.add_endpoint(ep):
                await broadcast_event(assessment_id, "endpoint_discovered", {
                    "path": path,
                    "method": "GET",
                    "status": "discovered",
                    "statusCode": resp.status_code,
                }, time.time() * 1000)

            # Capture security headers from the initial response
            if not surface.headers:
                for h in ["server", "x-powered-by", "x-frame-options",
                           "content-security-policy", "strict-transport-security",
                           "x-content-type-options", "referrer-policy",
                           "permissions-policy", "access-control-allow-origin"]:
                    val = resp.headers.get(h)
                    if val:
                        surface.headers[h] = val

            # Record security headers for this specific endpoint
            sec_headers = {}
            for h in ["strict-transport-security", "x-content-type-options",
                       "x-frame-options", "content-security-policy",
                       "referrer-policy", "permissions-policy"]:
                val = resp.headers.get(h)
                if val:
                    sec_headers[h] = val
            surface.endpoint_headers[path] = sec_headers

            # Identify the technology stack
            if not surface.tech_stack:
                server = resp.headers.get("server", "")
                powered_by = resp.headers.get("x-powered-by", "")
                if server:
                    surface.tech_stack["server"] = server
                if powered_by:
                    surface.tech_stack["framework"] = powered_by

                body_lower = body.lower()
                if "__next" in body or "_next/static" in body:
                    surface.tech_stack["frontend"] = "Next.js"
                elif "ng-app" in body or "angular" in body_lower:
                    surface.tech_stack["frontend"] = "Angular"
                elif "_app" in body and "react" in body_lower:
                    surface.tech_stack["frontend"] = "React"
                elif "vue" in body_lower or "__vue" in body:
                    surface.tech_stack["frontend"] = "Vue.js"
                elif "svelte" in body_lower:
                    surface.tech_stack["frontend"] = "Svelte"

                generator = re.search(r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)', body, re.I)
                if generator:
                    surface.tech_stack["generator"] = generator.group(1)

            # Gather cookies from response headers
            for cookie_header in resp.headers.get_list("set-cookie"):
                name = cookie_header.split("=")[0].strip()
                surface.cookies[name] = cookie_header

            # Pull out hyperlinks (ignoring static resources)
            skip_ext = {'.js', '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
                        '.woff', '.woff2', '.ttf', '.eot', '.map', '.webp', '.avif'}
            links = re.findall(r'href=["\']([^"\'#]+)["\']', body)
            for link in links:
                if link.startswith("javascript:") or link.startswith("mailto:") or link.startswith("tel:"):
                    continue
                link_lower = link.split('?')[0].lower()
                if any(link_lower.endswith(ext) for ext in skip_ext):
                    continue
                if '/assets/' in link or '/_next/static/' in link:
                    continue
                if '${' in link or '{{' in link:
                    continue
                full_url = urljoin(current_url, link)
                link_parsed = urlparse(full_url)
                if link_parsed.hostname == base.hostname and full_url not in visited:
                    to_visit.append(full_url)

            # Parse HTML form elements
            form_blocks = re.finditer(r'<form([^>]*)>(.*?)</form>', body, re.DOTALL | re.I)
            for form_match in form_blocks:
                attrs = form_match.group(1)
                form_body = form_match.group(2)

                action_m = re.search(r'action=["\']([^"\']*)["\']', attrs, re.I)
                method_m = re.search(r'method=["\']([^"\']*)["\']', attrs, re.I)
                action = action_m.group(1) if action_m else path
                method = (method_m.group(1) if method_m else "GET").upper()

                fields = []
                for input_match in re.finditer(r'<(?:input|textarea|select)([^>]*)>', form_body, re.I):
                    input_attrs = input_match.group(1)
                    name_m = re.search(r'name=["\']([^"\']+)["\']', input_attrs, re.I)
                    type_m = re.search(r'type=["\']([^"\']+)["\']', input_attrs, re.I)
                    if name_m:
                        fields.append({"name": name_m.group(1), "type": type_m.group(1) if type_m else "text"})

                if fields:
                    form = {
                        "action": urljoin(current_url, action),
                        "method": method,
                        "fields": fields,
                        "pageUrl": path,
                    }
                    surface.forms.append(form)

                    if method == "POST":
                        surface.add_endpoint({
                            "path": urlparse(urljoin(current_url, action)).path,
                            "method": "POST",
                            "params": [f["name"] for f in fields],
                            "source": "form",
                        })

                    # Identify authentication workflows from form fields
                    field_names = [f["name"].lower() for f in fields]
                    if "password" in field_names or "passwd" in field_names:
                        flow_type = "login"
                        if any(n in field_names for n in ["passwordrepeat", "password_repeat",
                                                           "confirm_password", "password2", "confirm"]):
                            flow_type = "register"
                        surface.auth_flows.append({
                            "type": flow_type,
                            "endpoint": urljoin(current_url, action),
                            "fields": field_names,
                        })

            # Discover API routes referenced in inline scripts and link elements
            api_patterns = re.findall(r'["\'](/api[^"\']*)["\']', body)
            api_patterns += re.findall(r'["\'](/v\d+/[^"\']*)["\']', body)
            api_patterns += re.findall(r'["\'](/rest/[^"\']*)["\']', body)
            api_patterns += re.findall(r'["\'](/graphql[^"\']*)["\']', body)
            for api_path in set(api_patterns):
                if api_path not in [r.get("path") for r in surface.api_routes]:
                    surface.api_routes.append({
                        "method": "GET",
                        "path": api_path,
                        "params": [],
                    })
                    surface.add_endpoint({
                        "path": api_path,
                        "method": "GET",
                        "source": "script",
                    })

        # Phase 2: Check well-known paths
        common_paths = [
            "/api", "/api/v1", "/api/v2", "/admin", "/login", "/register",
            "/signup", "/signin", "/auth", "/oauth", "/callback",
            "/docs", "/swagger", "/swagger-ui", "/graphql", "/graphiql",
            "/health", "/healthz", "/status", "/version", "/info",
            "/robots.txt", "/sitemap.xml", "/security.txt", "/.well-known/security.txt",
            "/.env", "/wp-admin", "/wp-login.php", "/phpmyadmin",
            "/api/users", "/api/auth", "/api/config", "/api/health",
            "/debug", "/trace", "/metrics", "/prometheus",
            "/_next/data", "/manifest.json", "/asset-manifest.json",
            "/rest/user/login", "/rest/user/register", "/rest/user/whoami",
            "/rest/user/change-password", "/rest/user/reset-password",
            "/rest/user/authentication-details",
            "/rest/products/search", "/rest/products/reviews",
            "/rest/basket", "/rest/order-history", "/rest/saveLoginIp",
            "/rest/memories", "/rest/chatbot/status", "/rest/2fa/status",
            "/api/Users", "/api/Users/1", "/api/Products", "/api/Products/1",
            "/api/Feedbacks", "/api/Feedbacks/1",
            "/api/BasketItems", "/api/Cards", "/api/Addresss",
            "/api/Complaints", "/api/Recycles", "/api/SecurityQuestions",
            "/api/SecurityAnswers", "/api/Quantitys",
            "/profile", "/accounting", "/administration",
            "/api/Challenges", "/api/Deliverys",
            "/api/accounts", "/api/account", "/api/sessions", "/api/tokens",
            "/api/settings", "/api/preferences", "/api/notifications",
            "/api/search", "/api/upload", "/api/files", "/api/images",
            "/api/comments", "/api/reviews", "/api/orders", "/api/payments",
            "/api/admin", "/api/admin/users", "/api/admin/config",
            "/auth/login", "/auth/register", "/auth/token", "/auth/refresh",
            "/user/login", "/user/register", "/users/login", "/users/register",
            "/account/login", "/account/register",
            "/v1/auth/login", "/v1/auth/register",
            "/v1/users", "/v1/products", "/v1/orders",
            "/ftp", "/backup", "/dump.sql", "/database.sql",
            "/config.json", "/config.yml", "/application.yml",
            "/.git/config", "/.git/HEAD",
            "/server-status", "/server-info",
        ]

        await broadcast_event(assessment_id, "agent_thought", {
            "thought": f"Probing {len(common_paths)} common paths..."
        }, time.time() * 1000)

        # Test paths concurrently in groups of 10
        for i in range(0, len(common_paths), 10):
            batch = common_paths[i:i+10]
            probe_tasks = []
            for path in batch:
                test_url = urljoin(url, path)
                if test_url in visited:
                    continue
                probe_tasks.append(_probe_path(client, url, path, surface, assessment_id))
            if probe_tasks:
                await asyncio.gather(*probe_tasks, return_exceptions=True)

        # Phase 3: JavaScript route extraction and form submission testing
        await asyncio.gather(
            _discover_js_routes(client, url, assessment_id, surface),
            _submit_forms(client, url, assessment_id, surface),
            return_exceptions=True,
        )

        # Phase 4: Automatically infer auth endpoints and API routes from collected paths
        _detect_auth_flows_from_paths(surface, url)
        _detect_api_routes_from_endpoints(surface)

    await broadcast_event(assessment_id, "agent_thought", {
        "thought": f"HTTP crawl complete: {len(surface.endpoints)} endpoints found"
    }, time.time() * 1000)

    return surface


async def _discover_js_routes(client: httpx.AsyncClient, target_url: str, assessment_id: str, surface: ExposureMap):
    """Analyze JavaScript files for route declarations to uncover hidden endpoints."""
    js_urls = set()
    base = urlparse(target_url)

    try:
        resp = await client.get(target_url, timeout=10)
        body = resp.text
        script_srcs = re.findall(r'<script[^>]*src=["\']([^"\']+)["\']', body, re.I)
        for src in script_srcs:
            if src.endswith('.js') or '.js?' in src:
                full_url = urljoin(target_url, src)
                if urlparse(full_url).hostname == base.hostname:
                    js_urls.add(full_url)

        # Discover webpack/Vite chunk bundles
        chunk_patterns = [
            r'["\']((?:/static/js|/assets|/_next/static/chunks)/[^"\']+\.js[^"\']*)["\']',
            r'["\']((?:chunk|vendor|main|app)[.-][a-f0-9]+\.js)["\']',
        ]
        for pattern in chunk_patterns:
            for match in re.findall(pattern, body):
                chunk_url = urljoin(target_url, match)
                if urlparse(chunk_url).hostname == base.hostname:
                    js_urls.add(chunk_url)

        # Check for Next.js build manifest and CRA asset manifest
        for manifest_path in ["/_next/static/buildManifest.js", "/asset-manifest.json"]:
            try:
                manifest_url = urljoin(target_url, manifest_path)
                manifest_resp = await client.get(manifest_url, timeout=8)
                if manifest_resp.status_code == 200:
                    manifest_text = manifest_resp.text
                    manifest_js_files = re.findall(r'["\']((?:/|_next)[^"\']+\.js)["\']', manifest_text)
                    for jsf in manifest_js_files[:20]:
                        js_full = urljoin(target_url, jsf)
                        if urlparse(js_full).hostname == base.hostname:
                            js_urls.add(js_full)
            except Exception:
                pass
    except Exception:
        pass

    if not js_urls:
        return

    await broadcast_event(assessment_id, "browser_action", {
        "action": "js_scan_started", "target": target_url, "result": f"Found {len(js_urls)} JS files"
    }, time.time() * 1000)

    route_patterns = [
        r'["\'](/api/[^"\'\\]+)["\']',
        r'["\'](/v\d+/[^"\'\\]+)["\']',
        r'path:\s*["\']([^"\']+)["\']',
        r'Route\s+path=["\']([^"\']+)["\']',
        r'router\.(get|post|put|delete|patch)\(["\']([^"\']+)["\']',
        r'fetch\(["\']([^"\']+)["\']',
        r'axios\.(get|post|put|delete)\(["\']([^"\']+)["\']',
        # SPA route patterns — React Router v6, Vue Router, Next.js
        r'createBrowserRouter\s*\(\s*\[.*?path:\s*["\']([^"\']+)["\']',
        r'\$route\.push\s*\(\s*["\']([^"\']+)["\']',
        r'router\.push\s*\(\s*["\']([^"\']+)["\']',
        r'Link\s+(?:to|href)=["\']([^"\']+)["\']',
        r'navigate\(["\']([^"\']+)["\']',
        # API base URL extraction from config patterns
        r'(?:API_URL|BASE_URL|baseURL|apiUrl|api_base)\s*[:=]\s*["\']([^"\']+)["\']',
    ]

    discovered = 0
    for js_url in list(js_urls)[:15]:  # Increased from 5 to 15
        try:
            js_resp = await client.get(js_url, timeout=10)
            if len(js_resp.text) > 200000:  # Increased from 50KB to 200KB
                js_text = js_resp.text[:200000]
            else:
                js_text = js_resp.text

            for pattern in route_patterns:
                matches = re.findall(pattern, js_text)
                for match in matches:
                    route = match[-1] if isinstance(match, tuple) else match
                    if not route:
                        continue
                    # Handle full URLs — extract path if same host
                    if route.startswith("http"):
                        route_parsed = urlparse(route)
                        if route_parsed.hostname == base.hostname:
                            route = route_parsed.path or "/"
                        else:
                            continue
                    if not route.startswith('/'):
                        continue
                    if any(route.endswith(ext) for ext in ('.js', '.css', '.png', '.jpg', '.svg', '.ico')):
                        continue

                    ep = {"path": route, "method": "GET", "params": [], "source": "js_analysis"}
                    if surface.add_endpoint(ep):
                        discovered += 1
                        await broadcast_event(assessment_id, "endpoint_discovered", {
                            "path": route, "method": "GET", "status": "discovered", "source": "js_analysis",
                        }, time.time() * 1000)
                        await broadcast_event(assessment_id, "browser_action", {
                            "action": "js_route_found", "target": route,
                            "result": f"Found in {urlparse(js_url).path}"
                        }, time.time() * 1000)
        except Exception:
            continue

    if discovered:
        await broadcast_event(assessment_id, "agent_thought", {
            "thought": f"JS analysis discovered {discovered} additional routes"
        }, time.time() * 1000)


async def _submit_forms(client: httpx.AsyncClient, target_url: str, assessment_id: str, surface: ExposureMap):
    """Send test payloads to discovered forms to reveal post-submission endpoints."""
    for form in surface.forms[:10]:
        action = form.get("action", "")
        fields = form.get("fields", [])
        if not action or not fields:
            continue

        full_url = action if action.startswith("http") else urljoin(target_url, action)
        method = form.get("method", "POST").upper()

        test_data = {}
        for f in fields:
            fname = f.get("name", "") if isinstance(f, dict) else str(f)
            ftype = (f.get("type", "text") if isinstance(f, dict) else "text").lower()
            if "email" in fname.lower():
                test_data[fname] = "test@example.com"
            elif "pass" in fname.lower():
                test_data[fname] = "TestPass123"
            elif "name" in fname.lower():
                test_data[fname] = "TestUser"
            elif ftype == "number":
                test_data[fname] = "1"
            else:
                test_data[fname] = "test"

        try:
            if method == "POST":
                resp = await client.post(full_url, data=test_data, timeout=10)
            else:
                resp = await client.get(full_url, params=test_data, timeout=10)

            await broadcast_event(assessment_id, "browser_action", {
                "action": "form_submitted", "target": action,
                "result": f"HTTP {resp.status_code}"
            }, time.time() * 1000)

            if resp.status_code in (301, 302, 303, 307):
                location = resp.headers.get("location", "")
                if location:
                    loc_parsed = urlparse(urljoin(full_url, location))
                    ep = {"path": loc_parsed.path, "method": "GET", "params": [], "source": "form_redirect"}
                    if surface.add_endpoint(ep):
                        await broadcast_event(assessment_id, "endpoint_discovered", {
                            "path": loc_parsed.path, "method": "GET",
                            "status": "discovered", "source": "form_redirect",
                        }, time.time() * 1000)

            if resp.status_code == 200:
                new_links = re.findall(r'href=["\']([^"\'#]+)["\']', resp.text)
                base = urlparse(target_url)
                for link in new_links[:20]:
                    link_url = urljoin(full_url, link)
                    link_parsed = urlparse(link_url)
                    if link_parsed.hostname == base.hostname:
                        ep = {"path": link_parsed.path, "method": "GET", "params": [], "source": "form_follow"}
                        if surface.add_endpoint(ep):
                            await broadcast_event(assessment_id, "endpoint_discovered", {
                                "path": link_parsed.path, "method": "GET",
                                "status": "discovered", "source": "form_follow",
                            }, time.time() * 1000)
        except Exception:
            continue


def _detect_auth_flows_from_paths(surface: ExposureMap, base_url: str):
    """Infer authentication workflows from URL path patterns when HTML form analysis yields nothing."""
    if surface.auth_flows:
        return

    auth_keywords = ["login", "signin", "sign-in", "authenticate", "auth/token"]
    register_keywords = ["register", "signup", "sign-up", "create-account"]

    for ep in surface.endpoints:
        path = ep.get("path", "").lower()
        status = ep.get("statusCode", 0)
        if status == 404:
            continue

        full_endpoint = ep.get("path", "")
        if any(kw in path for kw in auth_keywords):
            surface.auth_flows.append({
                "type": "login",
                "endpoint": full_endpoint,
                "fields": ["email", "password"],
                "source": "path_detection",
            })
        elif any(kw in path for kw in register_keywords):
            surface.auth_flows.append({
                "type": "register",
                "endpoint": full_endpoint,
                "fields": ["email", "password", "passwordRepeat"],
                "source": "path_detection",
            })


def _detect_api_routes_from_endpoints(surface: ExposureMap):
    """Elevate discovered endpoints that match API route patterns into the api_routes list."""
    existing_api_paths = {r.get("path") for r in surface.api_routes}

    for ep in surface.endpoints:
        path = ep.get("path", "")
        ct = ep.get("contentType", "")
        status = ep.get("statusCode", 0)

        if "application/json" in ct and path not in existing_api_paths:
            surface.api_routes.append({
                "method": ep.get("method", "GET"),
                "path": path,
                "params": ep.get("params", []),
            })
            existing_api_paths.add(path)
        elif re.match(r'^/(api|rest|v\d+)/', path) and path not in existing_api_paths:
            surface.api_routes.append({
                "method": ep.get("method", "GET"),
                "path": path,
                "params": ep.get("params", []),
            })
            existing_api_paths.add(path)


async def _probe_path(client, base_url: str, path: str, surface: ExposureMap, assessment_id: str):
    """Test a single URL path and register it on the exposure map if it responds."""
    full_url = urljoin(base_url, path)
    try:
        resp = await client.get(full_url, timeout=8)
        if resp.status_code in (200, 201, 301, 302, 303, 307, 308, 401):
            ep = {
                "path": path,
                "method": "GET",
                "params": [],
                "authRequired": resp.status_code in (401, 403),
                "contentType": resp.headers.get("content-type", ""),
                "statusCode": resp.status_code,
                "source": "probe",
            }
            if surface.add_endpoint(ep):
                await broadcast_event(assessment_id, "endpoint_discovered", {
                    "path": path,
                    "method": "GET",
                    "status": "discovered",
                    "statusCode": resp.status_code,
                }, time.time() * 1000)

            ct = resp.headers.get("content-type", "")
            if "application/json" in ct:
                surface.api_routes.append({"method": "GET", "path": path, "params": []})
    except Exception:
        pass
