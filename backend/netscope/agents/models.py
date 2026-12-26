"""Connects to a language model: a local one through Ollama, or Claude in the cloud.

Both hide behind `Model`, so agents do not know which one they talk to, and the
tests can use a scripted one. Everything is off until `.env` says otherwise.
"""

from __future__ import annotations

import http.client
import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from netscope.agents.lookups import LOOKUPS

_LOCAL = {"127.0.0.1", "localhost", "::1"}
_TIMEOUT = 300
_MAX_TOKENS = 16_000
# A laptop can need minutes. The token limit stops small models that never finish.
_LOCAL_TIMEOUT = 600
_LOCAL_MAX_TOKENS = 2_000
# Claude models that can hand a declined request to another Claude model.
_WITH_FALLBACK = re.compile(r"claude-(?:opus-5|fable-5|sonnet-5-[56])")


class SetupError(RuntimeError):
    """The AI settings are incomplete. Shown to the user."""


class ModelError(RuntimeError):
    """The model did not give a usable answer. Shown to the user."""


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class Reply:
    text: str
    calls: list[ToolCall] = field(default_factory=list)
    raw: Any = None  # sent back unchanged in the next request


@dataclass
class ToolResults:
    results: list[tuple[ToolCall, str]]


Turn = str | Reply | ToolResults  # a str is a message to the model


class Model(Protocol):
    name: str
    cloud: bool

    def ask(self, system: str, turns: list[Turn], *, tools: bool, schema: dict | None) -> Reply: ...


def tool_definitions() -> list[dict]:
    return [
        {
            "name": name,
            "description": arguments.__doc__,
            "input_schema": arguments.model_json_schema(),
        }
        for name, arguments in LOOKUPS.items()
    ]


# -- settings --------------------------------------------------------------------


def read_env(path: Path) -> dict[str, str]:
    """Reads KEY=value lines. The values stay here; they are not exported."""
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except FileNotFoundError:
        return {}
    pairs = (
        line.split("=", 1) for line in lines if "=" in line and not line.lstrip().startswith("#")
    )
    return {key.strip(): value.strip().strip("'\"") for key, value in pairs}


def load_model(env_file: Path) -> Model | None:
    """The model chosen in `.env`, or None when AI is off."""
    env = read_env(env_file)
    provider = env.get("NETSCOPE_AI", "off").lower() or "off"
    if provider == "off":
        return None
    if provider == "ollama":
        return OllamaModel(
            env.get("OLLAMA_MODEL", ""), env.get("OLLAMA_URL") or "http://127.0.0.1:11434"
        )
    if provider == "claude":
        return ClaudeModel(
            env.get("ANTHROPIC_API_KEY", ""), env.get("CLAUDE_MODEL") or "claude-opus-5-6"
        )
    raise SetupError("NETSCOPE_AI in .env must be off, ollama or claude.")


# -- Ollama ----------------------------------------------------------------------


class OllamaModel:
    """A model on this computer. Refuses anything that would leave it."""

    cloud = False

    def __init__(self, name: str, url: str) -> None:
        if not name:
            raise SetupError(
                "Set OLLAMA_MODEL in .env, for example OLLAMA_MODEL=qwen3:4b-instruct."
            )
        if urlsplit(url).scheme != "http" or urlsplit(url).hostname not in _LOCAL:
            raise SetupError("OLLAMA_URL must point to this computer, for example 127.0.0.1.")
        if name.endswith("cloud"):
            raise SetupError("That Ollama model runs in the cloud. Choose one that runs locally.")
        self.name = name
        self._url = url.rstrip("/")
        # Ignore proxy settings, so requests cannot take a detour.
        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

    def check(self) -> None:
        """Raises SetupError when Ollama or the model is missing."""
        try:
            installed = [m["name"] for m in self._call("/api/tags", None, timeout=3)["models"]]
        except ModelError as error:
            raise SetupError(str(error)) from None
        if self.name not in installed and f"{self.name}:latest" not in installed:
            raise SetupError(f"Ollama does not have this model yet. Run: ollama pull {self.name}")

    def ask(self, system: str, turns: list[Turn], *, tools: bool, schema: dict | None) -> Reply:
        messages: list[dict] = [{"role": "system", "content": system}]
        for turn in turns:
            if isinstance(turn, str):
                messages.append({"role": "user", "content": turn})
            elif isinstance(turn, Reply):
                messages.append(turn.raw)
            else:
                messages += [
                    {"role": "tool", "tool_name": call.name, "content": text}
                    for call, text in turn.results
                ]
        body: dict[str, Any] = {
            "model": self.name,
            "messages": messages,
            "stream": False,
            "think": False,
            # Ollama's default context is small and silently drops the beginning.
            "options": {
                "num_ctx": 16_384,
                "num_predict": _LOCAL_MAX_TOKENS,
                "temperature": 0.2,
            },
        }
        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool["name"],
                        "description": tool["description"],
                        "parameters": tool["input_schema"],
                    },
                }
                for tool in tool_definitions()
            ]
        if schema:
            body["format"] = schema
        answer = self._call("/api/chat", body, _LOCAL_TIMEOUT)
        if answer.get("done_reason") == "length":
            raise ModelError(
                "The local model did not finish its answer. Models that always think out loud "
                "do this; try qwen3:4b-instruct."
            )
        message = answer["message"]
        calls = [
            ToolCall(str(i), call["function"]["name"], call["function"].get("arguments") or {})
            for i, call in enumerate(message.get("tool_calls") or [])
        ]
        return Reply(message.get("content", "").strip(), calls, message)

    def _call(self, path: str, body: dict | None, timeout: float) -> dict:
        request = urllib.request.Request(
            self._url + path,
            data=json.dumps(body).encode() if body else None,
            headers={"Content-Type": "application/json"},
        )
        try:
            with self._open(request, timeout=timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            try:
                reason = json.load(error)["error"]
            except (ValueError, KeyError, TypeError):
                reason = f"error {error.code}"
            raise ModelError(f"Ollama reported: {reason}") from None
        except TimeoutError:
            raise ModelError("The local model took too long to answer.") from None
        except (OSError, ValueError, http.client.HTTPException):
            raise ModelError("Ollama is not running on this computer.") from None


# -- Claude ----------------------------------------------------------------------


class ClaudeModel:
    """Claude through Anthropic's official library, with the key from `.env`."""

    cloud = True

    def __init__(self, api_key: str, name: str, **client_options: Any) -> None:
        if not api_key:
            raise SetupError("Set ANTHROPIC_API_KEY in .env to use Claude.")
        import anthropic  # slow to import and only needed here

        self._api = anthropic
        self.name = name
        # The address is fixed here, so an environment variable cannot redirect the data.
        self._client = anthropic.Anthropic(
            api_key=api_key,
            base_url="https://api.anthropic.com",
            timeout=_TIMEOUT,
            **client_options,
        )

    def check(self) -> None:
        """Nothing to check without sending something."""

    def ask(self, system: str, turns: list[Turn], *, tools: bool, schema: dict | None) -> Reply:
        messages: list[dict] = []
        for turn in turns:
            if isinstance(turn, str):
                messages.append({"role": "user", "content": turn})
            elif isinstance(turn, Reply):
                messages.append({"role": "assistant", "content": turn.raw})
            else:
                results = [
                    {"type": "tool_result", "tool_use_id": call.id, "content": text}
                    for call, text in turn.results
                ]
                messages.append({"role": "user", "content": results})
        options: dict[str, Any] = {"output_config": {"effort": "medium"}}
        if tools:
            options["tools"] = tool_definitions()
        if schema:
            options["output_config"]["format"] = {"type": "json_schema", "schema": schema}
        if _WITH_FALLBACK.match(self.name):
            options["betas"] = ["server-side-fallback-2026-07-01"]
            options["fallbacks"] = "default"
        response = self._send(system=system, messages=messages, **options)
        if response.stop_reason == "refusal":
            raise ModelError("Claude declined this request.")
        if response.stop_reason not in ("end_turn", "tool_use"):
            raise ModelError("Claude's answer was cut off. Try again.")
        text = "\n".join(block.text for block in response.content if block.type == "text")
        calls = [
            ToolCall(block.id, block.name, dict(block.input))
            for block in response.content
            if block.type == "tool_use" and response.stop_reason == "tool_use"
        ]
        return Reply(text.strip(), calls, response.content)

    def _send(self, **options: Any) -> Any:
        api = self._api
        try:
            return self._client.beta.messages.create(
                model=self.name, max_tokens=_MAX_TOKENS, **options
            )
        except (api.AuthenticationError, api.PermissionDeniedError):
            raise ModelError("Claude did not accept the API key in .env.") from None
        except api.NotFoundError:
            raise ModelError(f"Claude has no model called {self.name}.") from None
        except api.RateLimitError:
            raise ModelError("Too many requests to Claude. Wait a moment and try again.") from None
        except api.APIStatusError as error:
            raise ModelError(f"Claude reported an error: {error.message}") from None
        except api.APIConnectionError:
            raise ModelError("Claude could not be reached. Check the connection.") from None
