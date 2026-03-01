"""JWT Vulnerability Analyzer — tests for JWT misconfigurations and weaknesses."""

import base64
import json
import hashlib
import hmac
from agents.analyzers.base_analyzer import BaseAnalyzer


class JWTAnalyzer(BaseAnalyzer):
    name = "JWT"
    category = "JWT"

    async def should_run(self, attack_surface) -> bool:
        # Only run if auth flows exist or JWT-like tokens seen
        return bool(attack_surface.auth_flows)

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        weak_secrets = [
            "secret", "password", "123456", "key", "jwt_secret",
            "your-256-bit-secret", "mysecret", "changeme", "test",
            "default", "supersecret", "s3cr3t", "jwt", "token",
        ]

        try:
            # First, try to get a JWT token from auth endpoints
            jwt_token = None
            auth_endpoint = None

            for flow in attack_surface.auth_flows:
                endpoint = flow.get("endpoint", "")
                if not endpoint:
                    continue
                full_url = self.build_url(target_url, endpoint)

                # Try common credentials
                for creds in [
                    {"email": "test@test.com", "password": "test"},
                    {"email": "admin@admin.com", "password": "admin123"},
                    {"username": "admin", "password": "admin"},
                ]:
                    resp = await self.safe_post(client, full_url, json=creds)
                    if not resp or resp.status_code != 200:
                        continue

                    try:
                        data = resp.json()
                        for key in ["token", "access_token", "jwt", "id_token", "accessToken"]:
                            token = data.get(key, "")
                            if token and "." in token and len(token.split(".")) == 3:
                                jwt_token = token
                                auth_endpoint = endpoint
                                break
                    except Exception:
                        pass

                    if jwt_token:
                        break
                if jwt_token:
                    break

            if not jwt_token:
                # Check cookies from any page
                resp = await self.safe_get(client, target_url)
                if resp:
                    for cookie_name, cookie_value in resp.cookies.items():
                        if "." in cookie_value and len(cookie_value.split(".")) == 3:
                            try:
                                header_b64 = cookie_value.split(".")[0]
                                padding = 4 - len(header_b64) % 4
                                header_json = base64.urlsafe_b64decode(header_b64 + "=" * padding)
                                header = json.loads(header_json)
                                if "alg" in header:
                                    jwt_token = cookie_value
                                    break
                            except Exception:
                                pass

            if not jwt_token:
                return

            # Parse the JWT
            parts = jwt_token.split(".")
            try:
                header_b64 = parts[0]
                payload_b64 = parts[1]
                padding = 4 - len(header_b64) % 4
                header = json.loads(base64.urlsafe_b64decode(header_b64 + "=" * padding))
                padding2 = 4 - len(payload_b64) % 4
                payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * padding2))
            except Exception:
                return

            test_results.append({
                "endpoint": auth_endpoint or "/",
                "method": "POST",
                "payload": "JWT header analysis",
                "jwt_header": header,
                "jwt_payload": {k: str(v)[:100] for k, v in payload.items()},
            })

            alg = header.get("alg", "")
            await self.emit_attempt(scan_id, auth_endpoint or "/", "POST", "JWT", f"Algorithm: {alg}")

            # Test 1: alg:none attack
            none_header = base64.urlsafe_b64encode(
                json.dumps({"alg": "none", "typ": "JWT"}).encode()
            ).rstrip(b"=").decode()
            none_token = f"{none_header}.{payload_b64}."

            await self.emit_attempt(scan_id, "/", "GET", "JWT", "alg:none bypass")

            # Try using the none-token on protected endpoints
            for route in attack_surface.api_routes[:10]:
                path = route.get("path", "")
                if not path:
                    continue
                full_url = self.build_url(target_url, path)

                # Test with original token first (baseline)
                resp_orig = await self.safe_get(client, full_url, headers={
                    "Authorization": f"Bearer {jwt_token}"
                })
                if not resp_orig or resp_orig.status_code != 200:
                    continue

                # Test with alg:none token
                resp_none = await self.safe_get(client, full_url, headers={
                    "Authorization": f"Bearer {none_token}"
                })

                if resp_none and resp_none.status_code == 200:
                    test_results.append({
                        "endpoint": path, "method": "GET",
                        "payload": "alg:none JWT",
                        "status": resp_none.status_code,
                        "body_snippet": resp_none.text[:300],
                    })
                    await self.add_finding(state,
                        "JWT Algorithm None Bypass", "critical",
                        path, "GET", "alg:none",
                        f"Server accepts JWT with alg:none — complete auth bypass (HTTP 200)",
                        "CWE-327", email)
                    break

            # Test 2: Weak secret brute force
            if alg.startswith("HS"):
                signing_input = f"{parts[0]}.{parts[1]}".encode()

                for secret in weak_secrets:
                    if alg == "HS256":
                        sig = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
                    elif alg == "HS384":
                        sig = hmac.new(secret.encode(), signing_input, hashlib.sha384).digest()
                    elif alg == "HS512":
                        sig = hmac.new(secret.encode(), signing_input, hashlib.sha512).digest()
                    else:
                        continue

                    computed_sig = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
                    if computed_sig == parts[2]:
                        await self.add_finding(state,
                            "JWT Weak Secret", "critical",
                            auth_endpoint or "/", "POST", f"Secret: {secret}",
                            f"JWT signed with weak/guessable secret '{secret}' — tokens can be forged",
                            "CWE-326", email)
                        break

            # Test 3: Expired token still accepted
            import time as time_mod
            exp = payload.get("exp")
            if exp and isinstance(exp, (int, float)):
                now = time_mod.time()
                if exp < now:
                    # Token is already expired — check if it still works
                    for route in attack_surface.api_routes[:5]:
                        path = route.get("path", "")
                        if not path:
                            continue
                        full_url = self.build_url(target_url, path)
                        resp = await self.safe_get(client, full_url, headers={
                            "Authorization": f"Bearer {jwt_token}"
                        })
                        if resp and resp.status_code == 200:
                            await self.add_finding(state,
                                "JWT Expired Token Accepted", "high",
                                path, "GET", "Expired JWT",
                                f"Server accepts expired JWT (exp: {exp}, now: {int(now)})",
                                "CWE-613", email)
                            break

            # Test 4: Missing claims
            missing_claims = []
            if "exp" not in payload:
                missing_claims.append("exp (expiration)")
            if "iat" not in payload:
                missing_claims.append("iat (issued at)")
            if "iss" not in payload:
                missing_claims.append("iss (issuer)")

            if missing_claims:
                test_results.append({
                    "endpoint": auth_endpoint or "/",
                    "method": "POST",
                    "payload": "Missing JWT claims",
                    "missing_claims": missing_claims,
                })

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
