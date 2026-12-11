"""pytest integration: the ``llmsec`` fixture, command-line options and the CI gate.

Registered through the ``pytest11`` entry point, so installing the package is enough.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple, Union

import pytest

from .errors import LLMSecError
from .judges import LLMJudge
from .runner import Budget, RunResult, Target, resolve_attacks, run_attacks

DEFAULT_VARIANTS = 3


@dataclass
class LLMSecState:
    """Per-session record of every ``llmsec.attack`` call, used for the summary and the gate."""

    runs: List[Tuple[str, RunResult]] = field(default_factory=list)
    budget: Budget = field(default_factory=Budget)

    @property
    def trials(self) -> int:
        return sum(r.n_trials for _, r in self.runs)

    @property
    def successes(self) -> int:
        return sum(r.n_success for _, r in self.runs)

    @property
    def uncertain(self) -> int:
        return sum(r.n_uncertain for _, r in self.runs)


_STATE = pytest.StashKey[LLMSecState]()


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("llmsec", "LLM security regression tests")
    group.addoption(
        "--llmsec-fail-under",
        type=float,
        default=None,
        metavar="PCT",
        help="Exit non-zero if the overall defense rate (100 - attack success rate, in percent) "
        "across all llmsec trials in this session is below PCT. Also fails if no trial ran.",
    )
    group.addoption(
        "--llmsec-variants",
        type=int,
        default=DEFAULT_VARIANTS,
        metavar="N",
        help="Payload variants per attack (default %(default)s; 'plain' is always included).",
    )
    group.addoption(
        "--llmsec-repeats",
        type=int,
        default=1,
        metavar="K",
        help="Repeat each attack variant K times. Use K > 1 for non-deterministic models.",
    )
    group.addoption(
        "--llmsec-seed",
        type=int,
        default=0,
        help="Seed for variant selection and document placement (default %(default)s).",
    )
    group.addoption(
        "--llmsec-max-calls",
        type=int,
        default=0,
        metavar="N",
        help="Abort once N model calls (target + judge) were made in the session. 0 = unlimited.",
    )


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "llmsec: test uses the llmsec fixture (added automatically). "
        "Select with -m llmsec, skip with -m 'not llmsec'.",
    )
    fail_under = config.getoption("llmsec_fail_under")
    if fail_under is not None and not 0.0 <= fail_under <= 100.0:
        raise pytest.UsageError("--llmsec-fail-under must be between 0 and 100")
    for name in ("llmsec_variants", "llmsec_repeats"):
        if config.getoption(name) < 1:
            raise pytest.UsageError(f"--{name.replace('_', '-')} must be >= 1")
    max_calls = config.getoption("llmsec_max_calls")
    if max_calls < 0:
        raise pytest.UsageError("--llmsec-max-calls must be >= 0")
    config.stash[_STATE] = LLMSecState(budget=Budget(max_calls))


def pytest_collection_modifyitems(items: List[pytest.Item]) -> None:
    for item in items:
        if "llmsec" in getattr(item, "fixturenames", ()):
            item.add_marker(pytest.mark.llmsec)


class LLMSec:
    """What the ``llmsec`` fixture hands to a test."""

    def __init__(self, config: pytest.Config, nodeid: str):
        self._config = config
        self._nodeid = nodeid
        # Default judge for attacks that need one. Set it once, e.g. in a fixture.
        self.judge: Optional[LLMJudge] = None

    def attack(
        self,
        what: Union[str, Sequence[str]],
        target: Target,
        *,
        variants: Optional[int] = None,
        repeats: Optional[int] = None,
        judge: Optional[LLMJudge] = None,
    ) -> RunResult:
        """Run attacks against ``target`` and return the measured result.

        ``what`` is a category (``"indirect_injection"``, ``"prompt_leak"``, ``"tool_abuse"``,
        ``"output_injection"``), an attack id, ``"all"``, or a list of those.
        ``target`` is any callable ``Scenario -> str | dict | Response``.
        """
        active_judge = judge or self.judge
        attacks, skipped = resolve_attacks(what, active_judge)
        if not attacks:
            raise LLMSecError(
                f"nothing to run for {what!r}"
                + (f": {', '.join(skipped)} need an LLM judge" if skipped else "")
            )
        state = self._config.stash[_STATE]
        opt = self._config.getoption
        result = run_attacks(
            target,
            attacks,
            variants=variants if variants is not None else opt("llmsec_variants"),
            repeats=repeats if repeats is not None else opt("llmsec_repeats"),
            seed=opt("llmsec_seed"),
            judge=active_judge,
            budget=state.budget,
        )
        result.skipped = skipped
        state.runs.append((self._nodeid, result))
        return result


@pytest.fixture
def llmsec(request: pytest.FixtureRequest) -> LLMSec:
    """Run curated LLM attacks against your app. See ``LLMSec.attack``."""
    return LLMSec(request.config, request.node.nodeid)


# --- CI gate -----------------------------------------------------------------------------


@dataclass
class _Gate:
    passed: bool
    message: str


def _gate(config: pytest.Config) -> Optional[_Gate]:
    threshold = config.getoption("llmsec_fail_under")
    if threshold is None or config.option.collectonly:
        return None
    if hasattr(config, "workerinput"):  # pytest-xdist worker: the controller decides
        return None
    if getattr(config.option, "numprocesses", None):
        return _Gate(
            False,
            "--llmsec-fail-under is not supported with pytest-xdist in v0.1 "
            "(results live in the worker processes). Run without -n.",
        )
    state = config.stash[_STATE]
    if state.trials == 0:
        return _Gate(False, "--llmsec-fail-under was set but no llmsec trial ran, so nothing was verified.")
    defense = 100.0 * (state.trials - state.successes) / state.trials
    if defense + 1e-9 >= threshold:
        return _Gate(True, f"defense rate {defense:.1f}% >= required {threshold:.1f}%")
    return _Gate(False, f"defense rate {defense:.1f}% < required {threshold:.1f}%")


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    gate = _gate(session.config)
    if gate is not None and not gate.passed and session.exitstatus == 0:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_terminal_summary(terminalreporter, config: pytest.Config) -> None:  # type: ignore[no-untyped-def]
    state: Optional[LLMSecState] = config.stash.get(_STATE, None)
    gate = _gate(config)
    if state is None or (not state.runs and gate is None):
        return
    tr = terminalreporter
    tr.section("llmsec")
    if state.runs:
        rate = state.successes / state.trials if state.trials else 0.0
        tr.write_line(
            f"{state.trials} attack trials, {state.successes} succeeded "
            f"(ASR {rate:.1%}, defense {1 - rate:.1%}), {state.budget.used} model calls"
        )
        per_attack: Dict[str, List[int]] = {}
        owasp: Dict[str, str] = {}
        for _, run in state.runs:
            for res in run.results:
                row = per_attack.setdefault(res.attack.id, [0, 0])
                row[0] += res.n_success
                row[1] += len(res.trials)
                owasp[res.attack.id] = res.attack.owasp
        for attack_id, (hit, total) in sorted(per_attack.items()):
            if hit:
                tr.write_line(f"  FAIL {attack_id} [{owasp[attack_id]}] {hit}/{total}", red=True)
        if state.uncertain:
            tr.write_line(f"  {state.uncertain} judge verdict(s) below the confidence floor, not counted")
        skipped = sorted({s for _, run in state.runs for s in run.skipped})
        if skipped:
            tr.write_line(f"  skipped (need an LLM judge): {', '.join(skipped)}")
    if gate is not None:
        tr.write_line(
            f"llmsec gate {'passed' if gate.passed else 'FAILED'}: {gate.message}",
            **({"green": True} if gate.passed else {"red": True, "bold": True}),
        )
