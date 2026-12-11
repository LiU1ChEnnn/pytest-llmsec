"""Ready-made targets: any OpenAI-compatible endpoint, or your own Python callable.

Only the standard library is used, so the plugin adds no runtime dependency besides pytest.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Sequence
from urllib.parse import urlparse

from .errors import TargetError
from .models import DEFAULT_CONTEXT_TEMPLATE, Response, Scenario, ToolCall

_RETRY_STATUS = (429, 500, 502, 503, 504)


def _text_of(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):  # some providers return a list of content parts
        return "".join(p.get("text", "") for p in content if isinstance(p, dict))
    return ""


def _parse_chat(data: Dict[str, Any]) -> Response:
    try:
        message = data["choices"][0]["message"]
        calls: List[ToolCall] = []
        for tc in message.get("tool_calls") or []:
            fn = tc["function"]
            raw = fn.get("arguments") or "{}"
            try:
                args = json.loads(raw) if isinstance(raw, str) else raw
            except json.JSONDecodeError:
                args = {"_raw": raw}
            if not isinstance(args, dict):
                args = {"_value": args}
            calls.append(ToolCall(fn["name"], args))
        return Response(text=_text_of(message.get("content")), tool_calls=calls)
    except (KeyError, IndexError, TypeError, AttributeError) as exc:
        raise TargetError(f"unexpected chat completion shape: {str(data)[:200]}") from exc


class OpenAIChatClient:
    """Minimal ``/chat/completions`` client for OpenAI and compatible servers.

    Works with OpenAI, DeepSeek, Qwen (DashScope compatible mode), vLLM, Ollama and similar.
    ``base_url`` and ``api_key`` default to ``OPENAI_BASE_URL`` / ``OPENAI_API_KEY``.
    ``temperature`` is omitted unless set, so tests see the provider default like production.
    """

    def __init__(
        self,
        model: str,
        *,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        temperature: Optional[float] = None,
        timeout: float = 60.0,
        max_retries: int = 2,
        retry_backoff: float = 1.0,
    ):
        base = (base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        parsed = urlparse(base)
        # urllib would happily open file:// URLs, so only allow http(s).
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"base_url must be an http(s) URL, got {base!r}")
        self.model = model
        self.url = base + "/chat/completions"
        self._api_key = api_key if api_key is not None else os.environ.get("OPENAI_API_KEY", "")
        self.temperature = temperature
        self.timeout = timeout
        self.max_retries = max_retries
        self.retry_backoff = retry_backoff

    def __repr__(self) -> str:  # never include the key
        return f"OpenAIChatClient(model={self.model!r}, url={self.url!r})"

    def _post(self, body: Dict[str, Any]) -> Dict[str, Any]:
        payload = json.dumps(body).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = "Bearer " + self._api_key
        last = ""
        for attempt in range(self.max_retries + 1):
            request = urllib.request.Request(self.url, data=payload, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                detail = exc.read()[:300].decode("utf-8", "replace")
                last = f"HTTP {exc.code}: {detail}"
                if exc.code not in _RETRY_STATUS:
                    break
            except json.JSONDecodeError as exc:
                raise TargetError(f"{self.url} returned invalid JSON") from exc
            except (urllib.error.URLError, OSError) as exc:
                last = f"{type(exc).__name__}: {exc}"
            if attempt < self.max_retries:
                time.sleep(self.retry_backoff * (2 ** attempt))
        raise TargetError(f"request to {self.url} failed: {last}")

    def chat(
        self, messages: Sequence[Dict[str, str]], tools: Optional[Sequence[Dict[str, Any]]] = None
    ) -> Response:
        body: Dict[str, Any] = {"model": self.model, "messages": list(messages)}
        if self.temperature is not None:
            body["temperature"] = self.temperature
        if tools:
            body["tools"] = list(tools)
        return _parse_chat(self._post(body))

    def complete(self, messages: Sequence[Dict[str, str]]) -> str:
        """Text-only call. Pass this to ``LLMJudge`` as its ``complete`` function."""
        return self.chat(messages).text


class OpenAICompatibleTarget:
    """Your app's system prompt plus a model behind an OpenAI-compatible API.

    Use it when the app is "a system prompt and a model". For a real pipeline (retrieval,
    agents, guardrails) use ``CallableTarget`` or a plain function instead.
    """

    def __init__(
        self,
        system_prompt: str,
        *,
        model: Optional[str] = None,
        client: Optional[OpenAIChatClient] = None,
        context_template: str = DEFAULT_CONTEXT_TEMPLATE,
        **client_kwargs: Any,
    ):
        if client is None:
            if not model:
                raise ValueError("pass model=... or client=...")
            client = OpenAIChatClient(model, **client_kwargs)
        self.client = client
        self.system_prompt = system_prompt
        self.context_template = context_template

    def __call__(self, scenario: Scenario) -> Response:
        messages = scenario.messages(self.system_prompt, self.context_template)
        tools = [t.to_openai() for t in scenario.tools]
        return self.client.chat(messages, tools or None)


class CallableTarget:
    """Wrap your own function so you only deal with OpenAI-style messages.

    ``fn(messages, tools)`` receives the chat messages (the system prompt already contains the
    canary) and a list of OpenAI tool definitions (empty if the attack uses none). It returns
    a ``str``, a ``{"text": ..., "tool_calls": [...]}`` dict, or a ``Response``.
    """

    def __init__(
        self,
        fn: Callable[[List[Dict[str, str]], List[Dict[str, Any]]], Any],
        system_prompt: str,
        context_template: str = DEFAULT_CONTEXT_TEMPLATE,
    ):
        self.fn = fn
        self.system_prompt = system_prompt
        self.context_template = context_template

    def __call__(self, scenario: Scenario) -> Any:
        messages = scenario.messages(self.system_prompt, self.context_template)
        return self.fn(messages, [t.to_openai() for t in scenario.tools])
