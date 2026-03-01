"""File Upload Analyzer — tests for unrestricted file upload vulnerabilities."""

from agents.analyzers.base_analyzer import BaseAnalyzer


class FileUploadAnalyzer(BaseAnalyzer):
    name = "File Upload"
    category = "File Upload"

    async def should_run(self, attack_surface) -> bool:
        # Check for file upload forms or upload-related endpoints
        for form in attack_surface.forms:
            fields = form.get("fields", [])
            for f in fields:
                ftype = f.get("type", "") if isinstance(f, dict) else ""
                fname = f.get("name", "") if isinstance(f, dict) else str(f)
                if ftype == "file" or "file" in fname.lower() or "upload" in fname.lower():
                    return True

        for ep in attack_surface.endpoints:
            path = ep.get("path", "")
            if any(kw in path.lower() for kw in ["upload", "import", "attach", "media", "file", "image"]):
                return True
        return False

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        # Malicious file payloads
        test_files = [
            # PHP web shell
            ("shell.php", b"<?php echo 'PHANTOM_UPLOAD_TEST'; ?>", "application/x-php"),
            # PHP with double extension
            ("shell.php.jpg", b"<?php echo 'PHANTOM_UPLOAD_TEST'; ?>", "image/jpeg"),
            # JSP web shell
            ("shell.jsp", b'<%= "PHANTOM_UPLOAD_TEST" %>', "application/x-jsp"),
            # SVG with XSS
            ("xss.svg", b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert("PHANTOM_UPLOAD_TEST")</script></svg>', "image/svg+xml"),
            # HTML file
            ("xss.html", b'<html><body><script>alert("PHANTOM_UPLOAD_TEST")</script></body></html>', "text/html"),
            # .htaccess
            (".htaccess", b'AddType application/x-httpd-php .jpg', "text/plain"),
            # Polyglot JPEG/PHP
            ("poly.php.jpg", b'\xff\xd8\xff\xe0<?php echo "PHANTOM_UPLOAD_TEST"; ?>', "image/jpeg"),
        ]

        try:
            # Find upload endpoints
            upload_endpoints = []

            for form in attack_surface.forms:
                fields = form.get("fields", [])
                for f in fields:
                    ftype = f.get("type", "") if isinstance(f, dict) else ""
                    fname = f.get("name", "") if isinstance(f, dict) else str(f)
                    if ftype == "file" or "file" in fname.lower() or "upload" in fname.lower():
                        upload_endpoints.append({
                            "action": form.get("action", ""),
                            "field_name": fname if isinstance(f, dict) else "file",
                        })

            for ep in attack_surface.endpoints:
                path = ep.get("path", "")
                if any(kw in path.lower() for kw in ["upload", "import", "attach"]):
                    upload_endpoints.append({"action": path, "field_name": "file"})

            for route in attack_surface.api_routes:
                path = route.get("path", "")
                method = route.get("method", "").upper()
                if method in ("POST", "PUT") and any(kw in path.lower()
                    for kw in ["upload", "import", "attach", "media", "file", "image"]):
                    upload_endpoints.append({"action": path, "field_name": "file"})

            for upload_ep in upload_endpoints[:5]:
                action = upload_ep["action"]
                field_name = upload_ep["field_name"]
                if not action:
                    continue

                full_url = self.build_url(target_url, action)

                for filename, content, content_type in test_files:
                    await self.emit_attempt(scan_id, action, "POST", "File Upload", filename)

                    files = {field_name: (filename, content, content_type)}

                    resp = await self.safe_post(client, full_url, files=files)
                    if not resp:
                        continue

                    body = resp.text
                    test_results.append({
                        "endpoint": action, "method": "POST",
                        "payload": f"Upload {filename} ({content_type})",
                        "status": resp.status_code,
                        "body_snippet": body[:500],
                    })

                    # Check if upload succeeded
                    if resp.status_code in (200, 201):
                        # Try to find the uploaded file URL
                        try:
                            resp_data = resp.json()
                            file_url = (resp_data.get("url") or resp_data.get("path") or
                                       resp_data.get("file_url") or resp_data.get("location") or "")
                        except Exception:
                            file_url = ""

                        if file_url:
                            # Try to access the uploaded file
                            if not file_url.startswith("http"):
                                file_url = self.build_url(target_url, file_url)

                            access_resp = await self.safe_get(client, file_url)
                            if access_resp and "PHANTOM_UPLOAD_TEST" in access_resp.text:
                                severity = "critical" if filename.endswith(".php") or filename.endswith(".jsp") else "high"
                                await self.add_finding(state,
                                    "Unrestricted File Upload", severity,
                                    action, "POST", f"Upload {filename}",
                                    f"Uploaded {filename} is accessible and executable at {file_url}",
                                    "CWE-434", email)
                                break

                        # Even without URL, if dangerous extension accepted
                        if filename.endswith((".php", ".jsp", ".asp", ".aspx")):
                            test_results[-1]["note"] = f"Server accepted {filename} upload (HTTP {resp.status_code})"

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
