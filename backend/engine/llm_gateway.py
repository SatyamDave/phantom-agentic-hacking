"""LLM gateway — provides fast and deep model invocations via AWS Bedrock, plus stateful dialogue sessions."""

import os
import json
import time
import boto3
from botocore.exceptions import ClientError, ReadTimeoutError, ConnectTimeoutError
from botocore.config import Config as BotoConfig
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), '..', '..', '.env'))

_bedrock_handle = None

FAST_MODEL = "anthropic.claude-3-5-haiku-20241022-v1:0"
DEEP_MODEL = "us.anthropic.claude-sonnet-4-20250514-v1:0"

_MAX_RETRIES = 3
_RETRY_BACKOFF_BASE = 1.5


def _get_handle():
    global _bedrock_handle
    if _bedrock_handle is None:
        _bedrock_handle = boto3.client(
            "bedrock-runtime",
            region_name=os.getenv("AWS_DEFAULT_REGION", "us-west-2"),
            config=BotoConfig(
                read_timeout=60,
                connect_timeout=10,
                retries={"max_attempts": 2, "mode": "adaptive"},
            ),
        )
    return _bedrock_handle


def _invoke_with_retry(model_id: str, messages: list, system: str, max_tokens: int, retries: int = _MAX_RETRIES) -> str:
    """Call Bedrock converse with exponential backoff on throttling and transient errors."""
    handle = _get_handle()
    kwargs = {
        "modelId": model_id,
        "messages": messages,
        "inferenceConfig": {"maxTokens": max_tokens},
    }
    if system:
        kwargs["system"] = [{"text": system}]

    last_error = None
    for attempt in range(retries):
        try:
            response = handle.converse(**kwargs)
            return response["output"]["message"]["content"][0]["text"]
        except ClientError as e:
            error_code = e.response.get("Error", {}).get("Code", "")
            last_error = e
            if error_code in ("ThrottlingException", "TooManyRequestsException", "ServiceUnavailableException", "ModelTimeoutException"):
                wait = _RETRY_BACKOFF_BASE ** attempt
                print(f"[llm-retry] {error_code} on attempt {attempt+1}, waiting {wait:.1f}s", flush=True)
                time.sleep(wait)
                continue
            raise
        except (ReadTimeoutError, ConnectTimeoutError) as e:
            last_error = e
            wait = _RETRY_BACKOFF_BASE ** attempt
            print(f"[llm-retry] Timeout on attempt {attempt+1}, waiting {wait:.1f}s", flush=True)
            time.sleep(wait)
            continue
        except Exception as e:
            last_error = e
            if attempt < retries - 1:
                time.sleep(_RETRY_BACKOFF_BASE ** attempt)
                continue
            raise

    raise last_error or RuntimeError("LLM invocation failed after all retries")


def invoke_fast_model(prompt: str, system: str = "") -> str:
    """Send a lightweight, low-latency request through the fast model endpoint."""
    messages = [{"role": "user", "content": [{"text": prompt}]}]
    return _invoke_with_retry(FAST_MODEL, messages, system, max_tokens=4096)


def invoke_deep_model(prompt: str, system: str = "") -> str:
    """Send an advanced analytical request through the deep model endpoint."""
    messages = [{"role": "user", "content": [{"text": prompt}]}]
    return _invoke_with_retry(DEEP_MODEL, messages, system, max_tokens=8192)


def _invoke_with_tools(model_id: str, messages: list, system: str, tool_config: dict,
                       max_tokens: int, retries: int = _MAX_RETRIES) -> dict:
    """Call Bedrock converse with tool definitions. Returns the full assistant message content list."""
    handle = _get_handle()
    kwargs = {
        "modelId": model_id,
        "messages": messages,
        "inferenceConfig": {"maxTokens": max_tokens},
        "toolConfig": tool_config,
    }
    if system:
        kwargs["system"] = [{"text": system}]

    last_error = None
    for attempt in range(retries):
        try:
            response = handle.converse(**kwargs)
            msg = response["output"]["message"]
            return msg  # {"role": "assistant", "content": [...]}
        except ClientError as e:
            error_code = e.response.get("Error", {}).get("Code", "")
            last_error = e
            if error_code in ("ThrottlingException", "TooManyRequestsException", "ServiceUnavailableException", "ModelTimeoutException"):
                wait = _RETRY_BACKOFF_BASE ** attempt
                print(f"[llm-tools-retry] {error_code} on attempt {attempt+1}, waiting {wait:.1f}s", flush=True)
                time.sleep(wait)
                continue
            raise
        except (ReadTimeoutError, ConnectTimeoutError) as e:
            last_error = e
            wait = _RETRY_BACKOFF_BASE ** attempt
            print(f"[llm-tools-retry] Timeout on attempt {attempt+1}, waiting {wait:.1f}s", flush=True)
            time.sleep(wait)
            continue
        except Exception as e:
            last_error = e
            if attempt < retries - 1:
                time.sleep(_RETRY_BACKOFF_BASE ** attempt)
                continue
            raise

    raise last_error or RuntimeError("LLM tool invocation failed after all retries")


def _extract_tool_use(content_blocks: list) -> tuple[str | None, dict | None, str | None]:
    """Extract tool use from Bedrock converse response content blocks.
    Returns (tool_name, tool_input, tool_use_id) or (None, None, None)."""
    for block in content_blocks:
        if "toolUse" in block:
            tu = block["toolUse"]
            return tu.get("name"), tu.get("input", {}), tu.get("toolUseId")
    return None, None, None


# Probe tool definitions for Bedrock Converse API
PROBE_TOOLS = {
    "tools": [
        {
            "toolSpec": {
                "name": "http_request",
                "description": "Send an HTTP request to probe the target. Use for reconnaissance, testing endpoints, and observing responses.",
                "inputSchema": {
                    "json": {
                        "type": "object",
                        "properties": {
                            "method": {"type": "string", "enum": ["GET", "POST", "PUT", "DELETE", "PATCH"],
                                       "description": "HTTP method"},
                            "path": {"type": "string", "description": "URL path (e.g. /api/users)"},
                            "params": {"type": "object", "description": "Query parameters"},
                            "headers": {"type": "object", "description": "Additional HTTP headers"},
                            "body": {"type": "object", "description": "Request body (for POST/PUT/PATCH)"},
                            "reasoning": {"type": "string", "description": "Why this request is being made"},
                        },
                        "required": ["method", "path", "reasoning"],
                    }
                },
            }
        },
        {
            "toolSpec": {
                "name": "escalate",
                "description": "Escalate a detected signal with a targeted exploit payload. Use when initial probing suggests a vulnerability.",
                "inputSchema": {
                    "json": {
                        "type": "object",
                        "properties": {
                            "technique": {"type": "string", "description": "Attack technique name"},
                            "payload": {"type": "string", "description": "The exploit payload"},
                            "target": {"type": "string", "description": "Target endpoint path"},
                            "method": {"type": "string", "enum": ["GET", "POST", "PUT", "DELETE", "PATCH"]},
                            "content_type": {"type": "string", "enum": ["json", "form", "params"],
                                            "description": "How to encode the payload"},
                            "param_name": {"type": "string", "description": "Parameter/field name for the payload"},
                            "reasoning": {"type": "string", "description": "Why escalating with this technique"},
                        },
                        "required": ["technique", "payload", "target", "reasoning"],
                    }
                },
            }
        },
        {
            "toolSpec": {
                "name": "fuzz",
                "description": "Run a wordlist-based fuzz against a parameter. Use when you want to test multiple payloads systematically.",
                "inputSchema": {
                    "json": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string", "description": "Target endpoint path"},
                            "param": {"type": "string", "description": "Parameter name to fuzz"},
                            "method": {"type": "string", "enum": ["GET", "POST"],
                                      "description": "HTTP method for fuzzing"},
                            "wordlist": {"type": "string", "enum": ["sqli", "xss", "traversal", "cmdi", "nosql", "ssti"],
                                        "description": "Wordlist category to use"},
                            "reasoning": {"type": "string", "description": "Why fuzzing this parameter"},
                        },
                        "required": ["path", "param", "wordlist", "reasoning"],
                    }
                },
            }
        },
        {
            "toolSpec": {
                "name": "stop_probing",
                "description": "Stop the probe cycle. Use when all productive paths are exhausted or a vulnerability is confirmed.",
                "inputSchema": {
                    "json": {
                        "type": "object",
                        "properties": {
                            "reasoning": {"type": "string", "description": "Why stopping"},
                            "findings_summary": {"type": "string", "description": "Summary of what was found"},
                        },
                        "required": ["reasoning"],
                    }
                },
            }
        },
    ]
}


class DialogueCycle:
    """Stateful conversation manager for iterative reasoning cycles.

    Preserves message history between turns, allowing the model to build on
    prior observations and progressively refine its analytical approach.
    """

    def __init__(self, system: str, model: str = "fast", max_turns: int = 10, tools: dict | None = None):
        self.system = system
        self.model_id = FAST_MODEL if model == "fast" else DEEP_MODEL
        self.max_tokens = 4096 if model == "fast" else 8192
        self.max_turns = max_turns
        self.messages: list[dict] = []
        self.turn_count = 0
        self.tools = tools  # Bedrock toolConfig dict, e.g. PROBE_TOOLS

    def send(self, user_message: str) -> str | tuple[str, dict, str]:
        """Submit a message and receive a reply.

        When tools are configured, may return (tool_name, tool_input, tool_use_id).
        Otherwise returns text string.
        """
        if self.turn_count >= self.max_turns:
            if self.tools:
                return ("stop_probing", {"reasoning": "Maximum turns reached"}, "max-turns")
            return '{"action": "STOP", "reasoning": "Maximum turns reached"}'

        self.messages.append({"role": "user", "content": [{"text": user_message}]})

        try:
            if self.tools:
                assistant_msg = _invoke_with_tools(
                    self.model_id, self.messages, self.system, self.tools, self.max_tokens
                )
                self.messages.append(assistant_msg)
                self.turn_count += 1

                # Check for tool use in response
                tool_name, tool_input, tool_use_id = _extract_tool_use(assistant_msg.get("content", []))
                if tool_name:
                    return (tool_name, tool_input or {}, tool_use_id or "")

                # Fallback: extract text and try JSON parsing
                for block in assistant_msg.get("content", []):
                    if "text" in block:
                        return block["text"]
                return '{"action": "STOP", "reasoning": "No tool use or text in response"}'
            else:
                assistant_text = _invoke_with_retry(
                    self.model_id, self.messages, self.system, self.max_tokens
                )
                self.messages.append({"role": "assistant", "content": [{"text": assistant_text}]})
                self.turn_count += 1
                return assistant_text
        except Exception as e:
            self.messages.pop()
            print(f"[dialogue-error] Turn {self.turn_count}: {e}", flush=True)
            if self.tools:
                return ("stop_probing", {"reasoning": f"LLM error: {str(e)[:80]}"}, "error")
            return f'{{"action": "STOP", "reasoning": "LLM error: {str(e)[:80]}"}}'

    def feed_tool_result(self, tool_use_id: str, result: str) -> str | tuple[str, dict, str]:
        """Feed a tool result back and get the next action."""
        self.messages.append({
            "role": "user",
            "content": [{"toolResult": {"toolUseId": tool_use_id, "content": [{"text": result}]}}]
        })

        try:
            assistant_msg = _invoke_with_tools(
                self.model_id, self.messages, self.system, self.tools, self.max_tokens
            )
            self.messages.append(assistant_msg)
            self.turn_count += 1

            tool_name, tool_input, new_tool_use_id = _extract_tool_use(assistant_msg.get("content", []))
            if tool_name:
                return (tool_name, tool_input or {}, new_tool_use_id or "")

            for block in assistant_msg.get("content", []):
                if "text" in block:
                    return block["text"]
            return ("stop_probing", {"reasoning": "No further actions"}, "done")
        except Exception as e:
            print(f"[dialogue-tool-error] Turn {self.turn_count}: {e}", flush=True)
            return ("stop_probing", {"reasoning": f"LLM error: {str(e)[:80]}"}, "error")

    def inject_observation(self, observation: str) -> str | tuple[str, dict, str]:
        """Convenience method: feed an observation and retrieve the next planned action."""
        if self.tools:
            # For tool-equipped sessions, use feed_tool_result if we have a pending tool_use_id
            # Otherwise fall back to text message
            return self.send(f"OBSERVATION:\n{observation}")
        return self.send(f"OBSERVATION:\n{observation}")

    def get_history_summary(self) -> str:
        """Produce a condensed view of recent exchanges for diagnostic logging."""
        turns = []
        for msg in self.messages:
            role = msg["role"]
            text = msg["content"][0]["text"][:150]
            turns.append(f"[{role}] {text}...")
        return "\n".join(turns[-6:])
