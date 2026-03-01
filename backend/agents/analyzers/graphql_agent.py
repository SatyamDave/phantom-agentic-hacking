"""GraphQL Analyzer — tests for introspection, batching, injection, and DoS."""

import json
from agents.analyzers.base_analyzer import BaseAnalyzer


class GraphQLAnalyzer(BaseAnalyzer):
    name = "GraphQL"
    category = "GraphQL"

    GRAPHQL_PATHS = ["/graphql", "/graphiql", "/api/graphql", "/v1/graphql",
                     "/query", "/gql", "/graphql/console"]

    async def should_run(self, attack_surface) -> bool:
        all_paths = [ep.get("path", "") for ep in attack_surface.endpoints]
        all_paths += [r.get("path", "") for r in attack_surface.api_routes]
        return any(any(gp in p.lower() for gp in ["graphql", "graphiql", "gql"])
                   for p in all_paths) or True  # Always try common paths

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []
        graphql_url = None

        try:
            # Find GraphQL endpoint
            for gpath in self.GRAPHQL_PATHS:
                full_url = self.build_url(target_url, gpath)
                await self.emit_attempt(scan_id, gpath, "POST", "GraphQL", "Endpoint discovery")

                resp = await self.safe_post(client, full_url,
                    json={"query": "{ __typename }"},
                    headers={"Content-Type": "application/json"})

                if resp and resp.status_code == 200:
                    try:
                        data = resp.json()
                        if "data" in data or "errors" in data:
                            graphql_url = full_url
                            test_results.append({
                                "endpoint": gpath, "method": "POST",
                                "payload": "{ __typename }",
                                "status": 200,
                                "body_snippet": resp.text[:500],
                            })
                            break
                    except Exception:
                        pass

            if not graphql_url:
                return

            # Test 1: Introspection query
            introspection_query = """
            {
                __schema {
                    types {
                        name
                        fields {
                            name
                            type { name kind }
                        }
                    }
                    queryType { name }
                    mutationType { name }
                }
            }
            """
            await self.emit_attempt(scan_id, graphql_url, "POST", "GraphQL", "Introspection query")

            resp = await self.safe_post(client, graphql_url,
                json={"query": introspection_query},
                headers={"Content-Type": "application/json"})

            if resp and resp.status_code == 200:
                try:
                    data = resp.json()
                    if data.get("data", {}).get("__schema"):
                        schema = data["data"]["__schema"]
                        types = schema.get("types", [])
                        type_names = [t["name"] for t in types if not t["name"].startswith("__")]

                        test_results.append({
                            "endpoint": graphql_url, "method": "POST",
                            "payload": "Introspection",
                            "status": 200,
                            "types_found": len(type_names),
                            "type_names": type_names[:20],
                        })

                        await self.add_finding(state,
                            "GraphQL Introspection Enabled", "medium",
                            graphql_url, "POST", "{ __schema { types { name } } }",
                            f"Full schema exposed via introspection — {len(type_names)} types: {', '.join(type_names[:10])}",
                            "CWE-200", email)

                        # Look for sensitive types
                        sensitive_types = [t for t in type_names if any(
                            w in t.lower() for w in ["user", "admin", "auth", "token",
                            "password", "secret", "payment", "credit", "account", "session"])]

                        if sensitive_types:
                            test_results.append({
                                "endpoint": graphql_url,
                                "payload": "Sensitive types in schema",
                                "sensitive_types": sensitive_types,
                            })
                except Exception:
                    pass

            # Test 2: Query batching
            batch_query = [
                {"query": "{ __typename }"},
                {"query": "{ __typename }"},
                {"query": "{ __typename }"},
            ]
            await self.emit_attempt(scan_id, graphql_url, "POST", "GraphQL", "Batch query")

            resp = await self.safe_post(client, graphql_url,
                json=batch_query,
                headers={"Content-Type": "application/json"})

            if resp and resp.status_code == 200:
                try:
                    data = resp.json()
                    if isinstance(data, list) and len(data) >= 3:
                        test_results.append({
                            "endpoint": graphql_url, "method": "POST",
                            "payload": "Batch query (3 queries)",
                            "status": 200,
                            "batch_size": len(data),
                        })
                        await self.add_finding(state,
                            "GraphQL Batching Enabled", "low",
                            graphql_url, "POST", "Array of 3 queries",
                            f"Server accepts batched queries ({len(data)} responses) — enables brute force attacks",
                            "CWE-770", email)
                except Exception:
                    pass

            # Test 3: Field suggestion (info disclosure)
            resp = await self.safe_post(client, graphql_url,
                json={"query": "{ use }"},
                headers={"Content-Type": "application/json"})

            if resp and resp.status_code == 200:
                body = resp.text
                if "did you mean" in body.lower() or "suggestion" in body.lower():
                    test_results.append({
                        "endpoint": graphql_url, "method": "POST",
                        "payload": "{ use } — field suggestion",
                        "status": 200,
                        "body_snippet": body[:500],
                    })
                    await self.add_finding(state,
                        "GraphQL Field Suggestion Enabled", "low",
                        graphql_url, "POST", "{ use }",
                        f"Server suggests valid field names on typos — aids enumeration",
                        "CWE-200", email)

            # Test 4: Deep nesting DoS
            deep_query = "{ " + "a: __typename ".join([""] * 50) + "}"
            resp = await self.safe_post(client, graphql_url,
                json={"query": deep_query},
                headers={"Content-Type": "application/json"})

            if resp:
                test_results.append({
                    "endpoint": graphql_url, "method": "POST",
                    "payload": "Deeply nested query (50 fields)",
                    "status": resp.status_code,
                    "body_snippet": resp.text[:300],
                })

            # Test 5: SQL injection via GraphQL variables
            sqli_mutations = [
                '{ user(id: "1\' OR 1=1--") { id } }',
                '{ user(id: "1 UNION SELECT * FROM users--") { id } }',
            ]
            for sqli in sqli_mutations:
                resp = await self.safe_post(client, graphql_url,
                    json={"query": sqli},
                    headers={"Content-Type": "application/json"})
                if resp:
                    test_results.append({
                        "endpoint": graphql_url, "method": "POST",
                        "payload": sqli,
                        "status": resp.status_code,
                        "body_snippet": resp.text[:500],
                    })

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
