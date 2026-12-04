"""Thin adapters so the agent can use Claude, OpenAI, or a free local model (Ollama).

Each adapter keeps its own conversation history and exposes two methods:
  step()                -> (text, [ToolCall, ...])   ask the model what to do next
  add_tool_results(r)   -> feed tool outputs back
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Protocol


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict


class LLM(Protocol):
    provider: str
    model: str

    def start(self, system: str, user: str, tools: list[dict]) -> None: ...
    def step(self) -> tuple[str, list[ToolCall]]: ...
    def add_tool_results(self, results: list[tuple[str, str]]) -> None: ...
    def add_user(self, text: str) -> None: ...


DEFAULT_MODELS = {
    "anthropic": "claude-sonnet-5-5",
    "openai": "gpt-4.1-mini",
    "ollama": "llama3.1",
}


class AnthropicLLM:
    provider = "anthropic"

    def __init__(self, model: str | None = None, api_key: str | None = None, max_tokens: int = 1500) -> None:
        import anthropic  # imported here so the tool works without the package when AI is off
        self.client = anthropic.Anthropic(api_key=api_key or os.environ.get("ANTHROPIC_API_KEY"))
        self.model = model or os.environ.get("PHISH_MODEL") or DEFAULT_MODELS["anthropic"]
        self.max_tokens = max_tokens
        self.messages: list[dict] = []

    def start(self, system: str, user: str, tools: list[dict]) -> None:
        self.system = system
        self.tools = [{"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
                      for t in tools]
        self.messages = [{"role": "user", "content": user}]

    def step(self) -> tuple[str, list[ToolCall]]:
        resp = self.client.messages.create(model=self.model, max_tokens=self.max_tokens, system=self.system,
                                           tools=self.tools, messages=self.messages)
        content, text, calls = [], [], []
        for b in resp.content:
            if b.type == "text":
                content.append({"type": "text", "text": b.text})
                text.append(b.text)
            elif b.type == "tool_use":
                content.append({"type": "tool_use", "id": b.id, "name": b.name, "input": b.input})
                calls.append(ToolCall(b.id, b.name, dict(b.input or {})))
        self.messages.append({"role": "assistant", "content": content or [{"type": "text", "text": "(no output)"}]})
        return "\n".join(text), calls

    def add_tool_results(self, results: list[tuple[str, str]]) -> None:
        self.messages.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": i, "content": c} for i, c in results]})

    def add_user(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})


class OpenAILLM:
    """Works with OpenAI and with anything OpenAI-compatible, such as Ollama running locally."""
    provider = "openai"

    def __init__(self, model: str | None = None, api_key: str | None = None, base_url: str | None = None,
                 provider: str = "openai") -> None:
        import openai
        self.provider = provider
        if provider == "ollama":
            base_url = base_url or os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434/v1")
            api_key = api_key or "ollama"
        self.client = openai.OpenAI(api_key=api_key or os.environ.get("OPENAI_API_KEY"), base_url=base_url)
        self.model = model or os.environ.get("PHISH_MODEL") or DEFAULT_MODELS[provider]
        self.messages: list[dict] = []

    def start(self, system: str, user: str, tools: list[dict]) -> None:
        self.tools = [{"type": "function", "function": t} for t in tools]
        self.messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]

    def step(self) -> tuple[str, list[ToolCall]]:
        resp = self.client.chat.completions.create(model=self.model, messages=self.messages, tools=self.tools)
        msg = resp.choices[0].message
        calls = []
        for tc in msg.tool_calls or []:
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}
            calls.append(ToolCall(tc.id, tc.function.name, args if isinstance(args, dict) else {}))
        entry: dict = {"role": "assistant", "content": msg.content or ""}
        if msg.tool_calls:
            entry["tool_calls"] = [{"id": tc.id, "type": "function",
                                    "function": {"name": tc.function.name, "arguments": tc.function.arguments}}
                                   for tc in msg.tool_calls]
        self.messages.append(entry)
        return msg.content or "", calls

    def add_tool_results(self, results: list[tuple[str, str]]) -> None:
        for i, c in results:
            self.messages.append({"role": "tool", "tool_call_id": i, "content": c})

    def add_user(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})


class ScriptedLLM:
    """A fake model for tests and demos. Plays back a list of tool calls."""
    provider = "scripted"

    def __init__(self, script: list[list[tuple[str, dict]]], model: str = "scripted") -> None:
        self.script = list(script)
        self.model = model
        self.seen_results: list[tuple[str, str]] = []
        self._n = 0

    def start(self, system: str, user: str, tools: list[dict]) -> None:
        self.system, self.user, self.tools = system, user, tools

    def step(self) -> tuple[str, list[ToolCall]]:
        if not self.script:
            return "done", []
        turn = self.script.pop(0)
        calls = []
        for name, args in turn:
            self._n += 1
            calls.append(ToolCall(f"call_{self._n}", name, args))
        return "", calls

    def add_tool_results(self, results: list[tuple[str, str]]) -> None:
        self.seen_results += results

    def add_user(self, text: str) -> None:
        pass


def make_llm(provider: str, model: str | None = None) -> LLM | None:
    provider = (provider or "none").lower()
    if provider in ("none", "off", "rules"):
        return None
    if provider in ("anthropic", "claude"):
        return AnthropicLLM(model)
    if provider == "openai":
        return OpenAILLM(model)
    if provider == "ollama":
        return OpenAILLM(model, provider="ollama")
    raise ValueError(f"Unknown AI provider: {provider}. Use none, anthropic, openai or ollama.")
