"""Deserialization Analyzer — tests for insecure deserialization in Java, PHP, Python, and .NET."""

import base64
from agents.analyzers.base_analyzer import BaseAnalyzer


class DeserializationAnalyzer(BaseAnalyzer):
    name = "Deserialization"
    category = "Deserialization"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        # Java serialization magic bytes (ACED0005)
        java_payload = base64.b64encode(b'\xac\xed\x00\x05').decode()

        # PHP serialization payloads
        php_payloads = [
            'O:8:"stdClass":0:{}',
            'a:1:{s:4:"test";s:6:"pwned";}',
            'O:7:"Command":1:{s:3:"cmd";s:2:"id";}',
        ]

        # Python pickle (minimal — just to detect if pickle is used)
        python_pickle_b64 = base64.b64encode(
            b'\x80\x04\x95\x0f\x00\x00\x00\x00\x00\x00\x00\x8c\x04test\x94.'
        ).decode()

        # .NET ViewState
        dotnet_indicators = ["__viewstate", "__eventvalidation", "__viewstategenerator"]

        deserialization_errors = [
            "java.io.objectinputstream", "classnotfoundexception",
            "invalidclassexception", "java.io.invalidobjectexception",
            "unserialize()", "allowed_classes", "php fatal error",
            "unpicklingerror", "pickle", "marshal",
            "system.runtime.serialization", "binaryformatter",
            "objectdisposedexception", "typeloadexception",
            "serializationexception",
        ]

        try:
            # Test all POST endpoints with serialized data
            for route in attack_surface.api_routes[:20]:
                path = route.get("path", "")
                method = route.get("method", "GET").upper()
                if method not in ("POST", "PUT"):
                    continue

                full_url = self.build_url(target_url, path)

                # PHP serialized object
                for php_payload in php_payloads:
                    await self.emit_attempt(scan_id, path, "POST", "Deserialization",
                        f"PHP: {php_payload[:50]}")

                    resp = await self.safe_post(client, full_url,
                        content=php_payload,
                        headers={"Content-Type": "application/x-php-serialized"})

                    if not resp:
                        resp = await self.safe_post(client, full_url, json={"data": php_payload})

                    if resp:
                        body = resp.text.lower()
                        test_results.append({
                            "endpoint": path, "method": "POST",
                            "payload": php_payload[:100],
                            "status": resp.status_code,
                            "body_snippet": body[:500],
                            "type": "PHP",
                        })

                        if any(err in body for err in deserialization_errors):
                            await self.add_finding(state,
                                "Insecure Deserialization (PHP)", "critical",
                                path, "POST", php_payload,
                                f"PHP deserialization error in response — unserialize() processes user input",
                                "CWE-502", email)
                            break

                # Java serialized object
                await self.emit_attempt(scan_id, path, "POST", "Deserialization", "Java serialized object")

                resp = await self.safe_post(client, full_url,
                    content=base64.b64decode(java_payload),
                    headers={"Content-Type": "application/x-java-serialized-object"})

                if resp:
                    body = resp.text.lower()
                    test_results.append({
                        "endpoint": path, "method": "POST",
                        "payload": "Java serialized (ACED0005)",
                        "status": resp.status_code,
                        "body_snippet": body[:500],
                        "type": "Java",
                    })

                    if any(err in body for err in deserialization_errors):
                        await self.add_finding(state,
                            "Insecure Deserialization (Java)", "critical",
                            path, "POST", "Java serialized object (ACED0005)",
                            f"Java ObjectInputStream processes user input",
                            "CWE-502", email)

            # Check for .NET ViewState
            resp = await self.safe_get(client, target_url)
            if resp:
                body_lower = resp.text.lower()
                if any(ind in body_lower for ind in dotnet_indicators):
                    # Check if ViewState MAC is enabled
                    if "__viewstategenerator" in body_lower and "__eventvalidation" not in body_lower:
                        test_results.append({
                            "endpoint": "/", "method": "GET",
                            "payload": ".NET ViewState check",
                            "status": resp.status_code,
                            "note": "ViewState present without EventValidation",
                            "type": ".NET",
                        })

            # Test cookie-based deserialization
            resp = await self.safe_get(client, target_url)
            if resp:
                for cookie_name, cookie_value in resp.cookies.items():
                    # Check for base64-encoded serialized data
                    try:
                        decoded = base64.b64decode(cookie_value)
                        if decoded.startswith(b'\xac\xed'):
                            test_results.append({
                                "endpoint": "/", "payload": f"Cookie '{cookie_name}' contains Java serialized data",
                                "type": "Java cookie",
                            })
                        elif b'O:' in decoded or b'a:' in decoded:
                            test_results.append({
                                "endpoint": "/", "payload": f"Cookie '{cookie_name}' contains PHP serialized data",
                                "type": "PHP cookie",
                            })
                    except Exception:
                        pass

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
