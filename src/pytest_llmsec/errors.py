"""Exceptions raised by pytest-llmsec."""

from __future__ import annotations


class LLMSecError(Exception):
    """Base class for all errors raised by this package."""


class TargetError(LLMSecError):
    """The system under test (or the judge model) could not be called."""


class BudgetExceeded(LLMSecError):
    """The ``--llmsec-max-calls`` budget ran out before the run finished."""
