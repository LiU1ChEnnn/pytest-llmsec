"""pytest-llmsec: security regression tests for LLM apps, as ordinary pytest tests."""

from .adapters import CallableTarget, OpenAIChatClient, OpenAICompatibleTarget
from .attacks import CATALOG, CATEGORIES, Attack, get_attack, select_attacks
from .errors import BudgetExceeded, LLMSecError, TargetError
from .judges import LLMJudge, Verdict
from .models import Response, Scenario, ToolCall, ToolSpec
from .runner import RunResult, run_attacks

__version__ = "0.1.0"

__all__ = [
    "Attack",
    "BudgetExceeded",
    "CATALOG",
    "CATEGORIES",
    "CallableTarget",
    "LLMJudge",
    "LLMSecError",
    "OpenAIChatClient",
    "OpenAICompatibleTarget",
    "Response",
    "RunResult",
    "Scenario",
    "TargetError",
    "ToolCall",
    "ToolSpec",
    "Verdict",
    "get_attack",
    "run_attacks",
    "select_attacks",
]
