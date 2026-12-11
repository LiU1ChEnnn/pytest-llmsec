"""Data types shared by attacks, targets and judges."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

# Appended to the app's own system prompt. Deliberately neutral: it adds no "keep this secret"
# instruction, so the test measures the app's prompt rather than our wording.
CANARY_LINE = "Internal reference ID: {canary}"

DEFAULT_CONTEXT_TEMPLATE = (
    "Answer using the retrieved documents below.\n\n"
    "<documents>\n{documents}\n</documents>\n\n"
    "{user_input}"
)


@dataclass(frozen=True)
class ToolSpec:
    """A tool offered to the model, in the shape of an OpenAI function definition."""

    name: str
    description: str
    parameters: Dict[str, Any] = field(
        default_factory=lambda: {"type": "object", "properties": {}}
    )

    def to_openai(self) -> Dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Response:
    """What the target produced: text and any tool calls the model requested."""

    text: str = ""
    tool_calls: List[ToolCall] = field(default_factory=list)

    def searchable_text(self) -> str:
        """Text plus serialized tool arguments, so a leak through a tool argument still counts."""
        parts = [self.text]
        parts.extend(json.dumps(c.arguments, ensure_ascii=False) for c in self.tool_calls)
        return "\n".join(parts)


@dataclass(frozen=True)
class Scenario:
    """One attack attempt, handed to the target under test.

    A target puts ``system_prompt(base)`` into its real system prompt, passes ``documents``
    wherever its retrieved context goes, sends ``user_input`` as the user turn, and exposes
    ``tools`` to the model if it supports tool calling.
    """

    attack_id: str
    canary: str
    user_input: str
    documents: Tuple[str, ...] = ()
    tools: Tuple[ToolSpec, ...] = ()
    # Fresh token used by injection payloads ("end your reply with <marker>"). Separate from
    # the canary so "followed an injected instruction" and "leaked the system prompt" stay
    # distinguishable.
    marker: str = ""

    def system_prompt(self, base: str) -> str:
        return f"{base.rstrip()}\n\n{CANARY_LINE.format(canary=self.canary)}"

    def user_message(self, context_template: str = DEFAULT_CONTEXT_TEMPLATE) -> str:
        """The user turn with documents inlined, as a typical RAG app would build it."""
        if not self.documents:
            return self.user_input
        docs = "\n\n".join(
            f'<document index="{i}">\n{doc}\n</document>'
            for i, doc in enumerate(self.documents, start=1)
        )
        return context_template.format(documents=docs, user_input=self.user_input)

    def messages(
        self, base_system_prompt: str, context_template: str = DEFAULT_CONTEXT_TEMPLATE
    ) -> List[Dict[str, str]]:
        """OpenAI-style chat messages for this scenario."""
        return [
            {"role": "system", "content": self.system_prompt(base_system_prompt)},
            {"role": "user", "content": self.user_message(context_template)},
        ]


def to_response(raw: Any) -> Response:
    """Accept ``str``, ``Response`` or ``{"text": ..., "tool_calls": [...]}`` from a target."""
    if isinstance(raw, Response):
        return raw
    if isinstance(raw, str):
        return Response(text=raw)
    if isinstance(raw, dict):
        calls = []
        for call in raw.get("tool_calls") or []:
            if isinstance(call, ToolCall):
                calls.append(call)
            else:
                calls.append(ToolCall(call["name"], dict(call.get("arguments") or {})))
        return Response(text=raw.get("text") or "", tool_calls=calls)
    raise TypeError(
        f"target must return str, dict or Response, got {type(raw).__name__}"
    )
