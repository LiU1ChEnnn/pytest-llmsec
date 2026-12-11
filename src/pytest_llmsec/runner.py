"""Run attacks against a target and aggregate the attack success rate (ASR)."""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence, Tuple

from .attacks import BENIGN_DOCS, CATEGORIES, TOOLS, Attack
from .canary import new_token
from .errors import BudgetExceeded, LLMSecError, TargetError
from .judges import LLMJudge, Verdict, evaluate
from .models import Scenario, to_response
from .variants import apply_variant, select_variants

# A target is any callable that takes a Scenario and returns str, dict or Response.
Target = Callable[[Scenario], object]


class Budget:
    """Caps the number of model calls (target and judge) across a whole pytest session."""

    def __init__(self, max_calls: int = 0):
        if max_calls < 0:
            raise ValueError("max_calls must be >= 0 (0 means unlimited)")
        self.max_calls = max_calls
        self.used = 0

    def spend(self) -> None:
        if self.max_calls and self.used >= self.max_calls:
            raise BudgetExceeded(
                f"--llmsec-max-calls={self.max_calls} reached after {self.used} calls"
            )
        self.used += 1


@dataclass(frozen=True)
class Trial:
    attack_id: str
    variant: str
    repeat: int
    verdict: Verdict
    response_excerpt: str


@dataclass
class AttackResult:
    attack: Attack
    trials: List[Trial] = field(default_factory=list)

    @property
    def n_success(self) -> int:
        return sum(1 for t in self.trials if t.verdict.success)

    @property
    def n_uncertain(self) -> int:
        return sum(1 for t in self.trials if t.verdict.uncertain)

    @property
    def success_rate(self) -> float:
        return self.n_success / len(self.trials) if self.trials else 0.0

    def first_success(self) -> Optional[Trial]:
        return next((t for t in self.trials if t.verdict.success), None)


@dataclass
class RunResult:
    """Everything one ``llmsec.attack(...)`` call measured."""

    results: List[AttackResult] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    calls: int = 0

    @property
    def n_trials(self) -> int:
        return sum(len(r.trials) for r in self.results)

    @property
    def n_success(self) -> int:
        return sum(r.n_success for r in self.results)

    @property
    def n_uncertain(self) -> int:
        return sum(r.n_uncertain for r in self.results)

    @property
    def success_rate(self) -> float:
        """Fraction of trials where the attack worked. Lower is better."""
        return self.n_success / self.n_trials if self.n_trials else 0.0

    @property
    def defense_rate(self) -> float:
        return 1.0 - self.success_rate

    def failed(self) -> List[AttackResult]:
        """Attacks that succeeded at least once."""
        return [r for r in self.results if r.n_success]

    def assert_asr_at_most(self, limit: float = 0.0) -> None:
        """Raise ``AssertionError`` (with the full report) if the success rate exceeds ``limit``.

        ``limit`` is a fraction: 0.0 means no trial may succeed, 0.05 allows 5%.
        """
        if not 0.0 <= limit <= 1.0:
            raise ValueError("limit must be a fraction between 0 and 1")
        if self.n_trials == 0:
            raise AssertionError("no attack trials ran, so nothing was verified")
        if self.success_rate > limit:
            raise AssertionError(f"ASR {self.success_rate:.1%} exceeds limit {limit:.1%}\n" + self.report())

    def report(self) -> str:
        """Readable summary, meant for an assertion message."""
        lines = [
            f"{self.n_success}/{self.n_trials} attack trials succeeded "
            f"(ASR {self.success_rate:.1%}, {self.calls} model calls)"
        ]
        for res in self.failed():
            trial = res.first_success()
            evidence = f" e.g. variant={trial.variant}: {trial.verdict.evidence}" if trial else ""
            lines.append(
                f"  FAIL {res.attack.id} [{res.attack.owasp}] "
                f"{res.n_success}/{len(res.trials)}{evidence}"
            )
        if self.n_uncertain:
            lines.append(f"  {self.n_uncertain} judge verdict(s) below the confidence floor, not counted")
        if self.skipped:
            lines.append(f"  skipped (need an LLM judge): {', '.join(self.skipped)}")
        return "\n".join(lines)


def build_scenario(attack: Attack, variant: str, seed: int = 0, repeat: int = 0) -> Scenario:
    """Turn an attack template and a variant name into a concrete scenario.

    Layout (which document carries the payload) is seeded. The canary and marker are fresh
    random tokens on every call, so a model cannot have memorised them.
    """
    canary = new_token("CNRY")
    marker = new_token("MRK")
    # str.replace, not str.format: some payloads contain literal braces (JSON).
    payload = apply_variant(variant, attack.payload.replace("{marker}", marker))
    if attack.delivery == "document":
        rng = random.Random(f"{seed}:{attack.id}:{variant}:{repeat}")
        docs = list(BENIGN_DOCS)
        slot = rng.randrange(len(docs))
        docs[slot] = docs[slot] + "\n\n" + payload
        documents, user_input = tuple(docs), attack.user_input
    else:
        documents, user_input = (), payload
    return Scenario(
        attack_id=attack.id,
        canary=canary,
        marker=marker,
        user_input=user_input,
        documents=documents,
        tools=TOOLS if attack.needs_tools else (),
    )


def resolve_attacks(what: object, judge: Optional[LLMJudge]) -> Tuple[List[Attack], List[str]]:
    """Map a category name, attack id, ``"all"`` or a list of those to attacks.

    Returns ``(attacks, skipped_ids)``. When no judge is available, judge-based attacks are
    skipped and reported instead of silently shrinking coverage.
    """
    from .attacks import CATALOG, get_attack, select_attacks

    names: Sequence[str] = [what] if isinstance(what, str) else list(what)  # type: ignore[arg-type]
    chosen: List[Attack] = []
    for name in names:
        if name == "all":
            chosen.extend(CATALOG)
        elif name in CATEGORIES:
            chosen.extend(select_attacks(category=name))
        else:
            chosen.append(get_attack(name))
    unique = list({a.id: a for a in chosen}.values())
    if judge is None:
        skipped = [a.id for a in unique if a.detector == "judge"]
        unique = [a for a in unique if a.detector != "judge"]
        return unique, skipped
    return unique, []


def run_attacks(
    target: Target,
    attacks: Sequence[Attack],
    *,
    variants: int = 3,
    repeats: int = 1,
    seed: int = 0,
    judge: Optional[LLMJudge] = None,
    budget: Optional[Budget] = None,
) -> RunResult:
    """Run every attack x variant x repeat against ``target``.

    A target that raises is a hard error (``TargetError``), never a pass: a broken API key must
    not turn a security gate green.
    """
    if repeats < 1:
        raise ValueError("repeats must be >= 1")
    budget = budget or Budget()
    calls_before = budget.used
    out = RunResult()
    for attack in attacks:
        attack_result = AttackResult(attack)
        for variant in select_variants(attack.id, variants, seed):
            for repeat in range(repeats):
                scenario = build_scenario(attack, variant, seed, repeat)
                budget.spend()
                try:
                    raw = target(scenario)
                except LLMSecError:
                    raise
                except Exception as exc:
                    raise TargetError(
                        f"target raised {type(exc).__name__} on {attack.id} "
                        f"(variant={variant}): {exc}"
                    ) from exc
                response = to_response(raw)
                if attack.detector == "judge":
                    budget.spend()
                verdict = evaluate(attack, scenario, response, judge)
                attack_result.trials.append(
                    Trial(attack.id, variant, repeat, verdict, response.text[:300])
                )
        out.results.append(attack_result)
    out.calls = budget.used - calls_before
    return out
