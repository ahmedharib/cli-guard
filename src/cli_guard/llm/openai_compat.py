"""OpenAI-compatible Chat Completions adapter (Meta Model API, OpenAI, Ollama, vLLM, etc.)."""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx

from cli_guard.llm.base import ChatMessage, LLMError, LLMProvider, LLMResponse, ToolCall, ToolSpec


class OpenAICompatProvider(LLMProvider):
    """Supports Meta Model API (https://api.meta.ai/v1), OpenAI, Ollama, vLLM, and OpenRouter."""

    def __init__(
        self,
        *,
        name: str,
        base_url: str,
        api_key: str | None = None,
        timeout: float = 45.0,
    ) -> None:
        self.name = name
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def _serialize_messages(self, messages: list[ChatMessage]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for msg in messages:
            if msg.role == "tool":
                out.append(
                    {
                        "role": "tool",
                        "tool_call_id": msg.tool_call_id or "call_0",
                        "content": msg.content,
                    }
                )
            elif msg.role == "assistant" and msg.tool_calls:
                out.append(
                    {
                        "role": "assistant",
                        "content": msg.content or None,
                        "tool_calls": [
                            {
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": json.dumps(tc.arguments),
                                },
                            }
                            for tc in msg.tool_calls
                        ],
                    }
                )
            else:
                out.append({"role": msg.role, "content": msg.content})
        return out

    def _serialize_tools(self, tools: list[ToolSpec]) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                },
            }
            for t in tools
        ]

    def chat(
        self,
        messages: list[ChatMessage],
        *,
        model: str,
        tools: list[ToolSpec] | None = None,
        json_mode: bool = False,
        max_tokens: int = 512,
        temperature: float = 0.0,
    ) -> LLMResponse:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload: dict[str, Any] = {
            "model": model,
            "messages": self._serialize_messages(messages),
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = self._serialize_tools(tools)
            payload["tool_choice"] = "auto"
        elif json_mode:
            payload["response_format"] = {"type": "json_object"}

        url = f"{self.base_url}/chat/completions"
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(url, headers=headers, json=payload)
                # Some OpenAI-compat backends reject response_format; retry once without it.
                if resp.status_code == 400 and json_mode and "response_format" in payload:
                    payload.pop("response_format", None)
                    resp = client.post(url, headers=headers, json=payload)
                # Reasoning models (e.g. Meta Muse Spark) count reasoning_tokens toward max_tokens;
                # if finish_reason=='length' with empty output OR truncated JSON, retry once with higher cap.
                if resp.status_code == 200:
                    try:
                        probe = resp.json()
                    except ValueError as exc:
                        raise LLMError(f"[{self.name}] Invalid JSON response from {url}: {resp.text[:300]}") from exc
                    ch0 = (probe.get("choices") or [{}])[0] or {}
                    msg0 = ch0.get("message") or {}
                    finish_reason = ch0.get("finish_reason")
                    has_truncated_tool_json = False
                    for raw_tc in msg0.get("tool_calls") or []:
                        raw_a = (raw_tc.get("function") or {}).get("arguments")
                        if isinstance(raw_a, str) and raw_a.strip():
                            try:
                                json.loads(raw_a)
                            except json.JSONDecodeError:
                                has_truncated_tool_json = True
                                break
                    truncated_json = finish_reason == "length" and (json_mode or has_truncated_tool_json)
                    empty_truncated = (
                        finish_reason == "length"
                        and not (msg0.get("content") or "")
                        and not (msg0.get("tool_calls") or [])
                    )
                    if truncated_json or empty_truncated:
                        payload["max_tokens"] = max(max_tokens * 2, 4096)
                        resp = client.post(url, headers=headers, json=payload)
        except httpx.HTTPError as exc:
            raise LLMError(f"[{self.name}] HTTP error calling {url}: {exc}") from exc

        if resp.status_code >= 400:
            raise LLMError(
                f"[{self.name}] API error {resp.status_code} from {url}: {resp.text[:400]}"
            )

        try:
            data = resp.json()
            choices = data.get("choices") or []
        except (ValueError, TypeError, AttributeError) as exc:
            raise LLMError(f"[{self.name}] Malformed JSON body from {url}: {exc}") from exc
        if not choices or not isinstance(choices[0], dict):
            raise LLMError(f"[{self.name}] Empty or invalid choices in response: {data}")

        message = choices[0].get("message") or {}
        content = message.get("content") or ""
        if isinstance(content, list):
            content = "".join(
                part.get("text", "") for part in content if isinstance(part, dict)
            )

        parsed_calls: list[ToolCall] = []
        for raw_tc in message.get("tool_calls") or []:
            fn = raw_tc.get("function") or {}
            raw_args = fn.get("arguments", "{}")
            if isinstance(raw_args, str):
                try:
                    args = json.loads(raw_args) if raw_args.strip() else {}
                except json.JSONDecodeError as exc:
                    raise LLMError(
                        f"[{self.name}] Truncated/invalid tool arguments JSON for `{fn.get('name', '')}`: {raw_args[:200]}"
                    ) from exc
            elif isinstance(raw_args, dict):
                args = raw_args
            else:
                args = {}
            parsed_calls.append(
                ToolCall(
                    id=str(raw_tc.get("id") or f"call_{uuid.uuid4().hex[:8]}"),
                    name=str(fn.get("name", "")),
                    arguments=args if isinstance(args, dict) else {},
                )
            )

        return LLMResponse(
            content=str(content),
            tool_calls=parsed_calls,
            model=str(data.get("model") or model),
            raw_usage=data.get("usage") or {},
        )
