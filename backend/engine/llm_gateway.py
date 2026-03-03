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


class DialogueCycle:
    """Stateful conversation manager for iterative reasoning cycles.

    Preserves message history between turns, allowing the model to build on
    prior observations and progressively refine its analytical approach.
    """

    def __init__(self, system: str, model: str = "fast", max_turns: int = 10):
        self.system = system
        self.model_id = FAST_MODEL if model == "fast" else DEEP_MODEL
        self.max_tokens = 4096 if model == "fast" else 8192
        self.max_turns = max_turns
        self.messages: list[dict] = []
        self.turn_count = 0

    def send(self, user_message: str) -> str:
        """Submit a message and receive a reply while preserving the full dialogue."""
        if self.turn_count >= self.max_turns:
            return '{"action": "STOP", "reasoning": "Maximum turns reached"}'

        self.messages.append({"role": "user", "content": [{"text": user_message}]})

        try:
            assistant_text = _invoke_with_retry(
                self.model_id, self.messages, self.system, self.max_tokens
            )
        except Exception as e:
            # Remove the failed user message so the conversation stays consistent
            self.messages.pop()
            print(f"[dialogue-error] Turn {self.turn_count}: {e}", flush=True)
            return f'{{"action": "STOP", "reasoning": "LLM error: {str(e)[:80]}"}}'

        self.messages.append({"role": "assistant", "content": [{"text": assistant_text}]})
        self.turn_count += 1

        return assistant_text

    def inject_observation(self, observation: str) -> str:
        """Convenience method: feed an observation and retrieve the next planned action."""
        return self.send(f"OBSERVATION:\n{observation}")

    def get_history_summary(self) -> str:
        """Produce a condensed view of recent exchanges for diagnostic logging."""
        turns = []
        for msg in self.messages:
            role = msg["role"]
            text = msg["content"][0]["text"][:150]
            turns.append(f"[{role}] {text}...")
        return "\n".join(turns[-6:])
