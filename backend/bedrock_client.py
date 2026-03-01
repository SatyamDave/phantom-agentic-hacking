"""AWS Bedrock Claude API wrapper."""

import os
import json
import boto3
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))

_bedrock_client = None


def _get_client():
    global _bedrock_client
    if _bedrock_client is None:
        _bedrock_client = boto3.client(
            "bedrock-runtime",
            region_name=os.getenv("AWS_DEFAULT_REGION", "us-west-2"),
        )
    return _bedrock_client


def call_haiku(prompt: str, system: str = "") -> str:
    """Call Claude Haiku via Bedrock for fast, cheap tasks."""
    client = _get_client()

    messages = [{"role": "user", "content": prompt}]
    body = {
        "anthropic_version": "bedrock-2023-10-16",
        "max_tokens": 4096,
        "messages": messages,
    }
    if system:
        body["system"] = system

    response = client.invoke_model(
        modelId="anthropic.claude-3-5-haiku-20241022-v1:0",
        contentType="application/json",
        accept="application/json",
        body=json.dumps(body),
    )

    result = json.loads(response["body"].read())
    return result["content"][0]["text"]


def call_sonnet(prompt: str, system: str = "") -> str:
    """Call Claude Sonnet via Bedrock Converse API for complex reasoning tasks."""
    client = _get_client()

    messages = [{"role": "user", "content": [{"text": prompt}]}]
    kwargs = {
        "modelId": "us.anthropic.claude-sonnet-4-20250514-v1:0",
        "messages": messages,
        "inferenceConfig": {"maxTokens": 8192},
    }
    if system:
        kwargs["system"] = [{"text": system}]

    response = client.converse(**kwargs)
    return response["output"]["message"]["content"][0]["text"]
