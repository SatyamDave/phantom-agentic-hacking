"""Claude model client via AWS Bedrock — supports both one-shot calls and iterative conversation sessions."""

import os
import json
import boto3
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))

_bedrock_client = None

HAIKU_MODEL = "anthropic.claude-3-5-haiku-20241022-v1:0"
SONNET_MODEL = "us.anthropic.claude-sonnet-4-20250514-v1:0"


def _get_client():
    global _bedrock_client
    if _bedrock_client is None:
        _bedrock_client = boto3.client(
            "bedrock-runtime",
            region_name=os.getenv("AWS_DEFAULT_REGION", "us-west-2"),
        )
    return _bedrock_client


def call_haiku(prompt: str, system: str = "") -> str:
    """Invoke Claude Haiku through Bedrock Converse for lightweight, low-latency requests."""
    client = _get_client()

    messages = [{"role": "user", "content": [{"text": prompt}]}]
    kwargs = {
        "modelId": HAIKU_MODEL,
        "messages": messages,
        "inferenceConfig": {"maxTokens": 4096},
    }
    if system:
        kwargs["system"] = [{"text": system}]

    response = client.converse(**kwargs)
    return response["output"]["message"]["content"][0]["text"]


def call_sonnet(prompt: str, system: str = "") -> str:
    """Invoke Claude Sonnet through Bedrock Converse for advanced analytical tasks."""
    client = _get_client()

    messages = [{"role": "user", "content": [{"text": prompt}]}]
    kwargs = {
        "modelId": SONNET_MODEL,
        "messages": messages,
        "inferenceConfig": {"maxTokens": 8192},
    }
    if system:
        kwargs["system"] = [{"text": system}]

    response = client.converse(**kwargs)
    return response["output"]["message"]["content"][0]["text"]


class ReActSession:
    """Stateful conversation manager for iterative reasoning cycles.

    Preserves message history between turns, allowing the model to build on
    prior observations and progressively refine its attack approach.
    """

    def __init__(self, system: str, model: str = "haiku", max_turns: int = 10):
        self.system = system
        self.model_id = HAIKU_MODEL if model == "haiku" else SONNET_MODEL
        self.max_tokens = 4096 if model == "haiku" else 8192
        self.max_turns = max_turns
        self.messages: list[dict] = []
        self.turn_count = 0

    def send(self, user_message: str) -> str:
        """Submit a message and receive a reply while preserving the full dialogue."""
        if self.turn_count >= self.max_turns:
            return '{"action": "STOP", "reasoning": "Maximum turns reached"}'

        self.messages.append({"role": "user", "content": [{"text": user_message}]})

        client = _get_client()
        kwargs = {
            "modelId": self.model_id,
            "messages": self.messages,
            "inferenceConfig": {"maxTokens": self.max_tokens},
        }
        if self.system:
            kwargs["system"] = [{"text": self.system}]

        response = client.converse(**kwargs)
        assistant_text = response["output"]["message"]["content"][0]["text"]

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
        return "\n".join(turns[-6:])  # Last 3 exchanges
