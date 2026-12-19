"""Core data models and exceptions for PathPolicy (Week 1)."""

from __future__ import annotations

from dataclasses import dataclass

Chain = tuple[str, ...]
Hop = tuple[str, str]


class TraceFormatError(ValueError):
    """Raised when a trace file or trace structure is malformed."""


@dataclass(frozen=True)
class Span:
    """Single distributed-trace span representing one service invocation."""

    span_id: str
    parent_span_id: str | None
    service: str


@dataclass(frozen=True)
class Trace:
    """Collection of spans belonging to one distributed request trace."""

    trace_id: str
    spans: tuple[Span, ...]


@dataclass(frozen=True)
class Decision:
    """Access-control evaluation result for a single call chain."""

    allowed: bool
    reason: str


@dataclass(frozen=True)
class EvaluationMetrics:
    """Quantitative evaluation metrics for a policy on valid and/or invalid chains."""

    policy_name: str
    total_valid: int
    false_blocks: int
    false_block_rate: float
    total_invalid: int
    blocks: int
    block_rate: float
