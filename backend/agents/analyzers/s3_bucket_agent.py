"""S3 Bucket Analyzer — tests for misconfigured cloud storage buckets."""

import re
from urllib.parse import urlparse
from agents.analyzers.base_analyzer import BaseAnalyzer


class S3BucketAnalyzer(BaseAnalyzer):
    name = "S3 Bucket"
    category = "Cloud Storage"

    async def should_run(self, attack_surface) -> bool:
        # Look for S3/GCS/Azure URLs in endpoints or responses
        all_paths = [ep.get("path", "") for ep in attack_surface.endpoints]
        tech = str(attack_surface.tech_stack).lower()
        return (any("s3" in p or "storage" in p or "bucket" in p or "blob" in p for p in all_paths) or
                any(t in tech for t in ["aws", "s3", "gcs", "azure", "cloud"]) or True)

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        # Extract potential bucket names from the target
        parsed = urlparse(target_url)
        hostname = parsed.hostname or ""
        domain_parts = hostname.split(".")
        base_name = domain_parts[0] if domain_parts else "unknown"

        # Common bucket naming patterns
        bucket_variants = [
            base_name,
            f"{base_name}-assets",
            f"{base_name}-uploads",
            f"{base_name}-media",
            f"{base_name}-static",
            f"{base_name}-backup",
            f"{base_name}-dev",
            f"{base_name}-staging",
            f"{base_name}-prod",
            f"{base_name}-public",
            f"{base_name}-private",
            f"{base_name}-data",
            f"{base_name}-logs",
        ]

        # S3 bucket URL patterns
        bucket_urls = []
        for name in bucket_variants:
            bucket_urls.append(f"https://{name}.s3.amazonaws.com")
            bucket_urls.append(f"https://s3.amazonaws.com/{name}")

        # Also scan for GCS
        for name in bucket_variants[:5]:
            bucket_urls.append(f"https://storage.googleapis.com/{name}")

        try:
            for bucket_url in bucket_urls:
                await self.emit_attempt(scan_id, bucket_url, "GET", "S3 Bucket", "Bucket access check")

                resp = await self.safe_get(client, bucket_url)
                if not resp:
                    continue

                body = resp.text
                test_results.append({
                    "endpoint": bucket_url, "method": "GET",
                    "payload": "Bucket listing",
                    "status": resp.status_code,
                    "body_snippet": body[:500],
                })

                # Public listing
                if resp.status_code == 200 and ("<ListBucketResult" in body or "<Contents>" in body):
                    # Count objects
                    keys = re.findall(r'<Key>([^<]+)</Key>', body)
                    await self.add_finding(state,
                        "S3 Bucket Public Listing", "high",
                        bucket_url, "GET", "Public bucket access",
                        f"S3 bucket is publicly listable — {len(keys)} objects found: {', '.join(keys[:5])}",
                        "CWE-284", email)

                    # Check for sensitive files
                    sensitive = [k for k in keys if any(s in k.lower()
                        for s in [".env", "password", "secret", "credential", "key",
                                  ".sql", "backup", "dump", ".pem", ".key"])]
                    if sensitive:
                        await self.add_finding(state,
                            "S3 Bucket Sensitive Data", "critical",
                            bucket_url, "GET", "Sensitive files in public bucket",
                            f"Sensitive files found: {', '.join(sensitive[:10])}",
                            "CWE-538", email)

                # Public write test (PUT)
                elif resp.status_code == 200 or resp.status_code == 403:
                    # Try to upload a test file
                    test_file_url = f"{bucket_url}/phantom-test-{base_name}.txt"
                    put_resp = await self.safe_post(client, test_file_url)
                    # Note: using POST as proxy for PUT — httpx client

            # Scan page content for S3 URLs
            main_resp = await self.safe_get(client, target_url)
            if main_resp:
                s3_urls = re.findall(
                    r'https?://[a-zA-Z0-9.-]+\.s3[a-zA-Z0-9.-]*\.amazonaws\.com[^\s"\'<>]*',
                    main_resp.text)
                gcs_urls = re.findall(
                    r'https?://storage\.googleapis\.com/[a-zA-Z0-9._-]+',
                    main_resp.text)

                for found_url in list(set(s3_urls + gcs_urls))[:10]:
                    resp = await self.safe_get(client, found_url)
                    if resp and resp.status_code == 200:
                        test_results.append({
                            "endpoint": found_url, "method": "GET",
                            "payload": "Referenced bucket URL",
                            "status": resp.status_code,
                            "body_snippet": resp.text[:300],
                        })

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
