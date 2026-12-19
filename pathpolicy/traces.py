"""FR1 & FR2: Distributed trace loader and root-to-leaf call chain extractor."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Iterable

from pathpolicy.models import Chain, Span, Trace, TraceFormatError


def load_traces(file_path: str | Path) -> list[Trace]:
    """Load traces from a JSON file and validate required fields (FR1).

    Raises TraceFormatError on unreadable files, invalid JSON, missing 'traces'
    key, or spans missing non-empty 'spanId' or 'service'.
    """
    path = Path(file_path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TraceFormatError(f"Cannot read trace file '{path}': {exc}") from exc

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise TraceFormatError(f"Invalid JSON in '{path}': {exc}") from exc

    if not isinstance(payload, dict) or "traces" not in payload:
        raise TraceFormatError("Trace file must be a JSON object with a 'traces' key.")

    raw_traces = payload["traces"]
    if not isinstance(raw_traces, list):
        raise TraceFormatError("The 'traces' field must be a JSON list.")

    traces: list[Trace] = []
    for idx, raw_trace in enumerate(raw_traces):
        if not isinstance(raw_trace, dict):
            raise TraceFormatError(f"Trace at index {idx} must be a JSON object.")

        trace_id = str(raw_trace.get("traceId", f"trace-{idx}"))
        raw_spans = raw_trace.get("spans")
        if not isinstance(raw_spans, list):
            raise TraceFormatError(f"Trace '{trace_id}' must contain a 'spans' list.")

        spans: list[Span] = []
        for s_idx, raw_span in enumerate(raw_spans):
            if not isinstance(raw_span, dict):
                raise TraceFormatError(
                    f"Span at index {s_idx} in trace '{trace_id}' must be an object."
                )

            span_id = raw_span.get("spanId")
            service = raw_span.get("service")
            parent_span_id = raw_span.get("parentSpanId")

            if not isinstance(span_id, str) or not span_id.strip():
                raise TraceFormatError(
                    f"Span at index {s_idx} in trace '{trace_id}' is missing a valid 'spanId'."
                )
            if not isinstance(service, str) or not service.strip():
                raise TraceFormatError(
                    f"Span '{span_id}' in trace '{trace_id}' is missing a valid 'service'."
                )
            if parent_span_id is not None and (
                not isinstance(parent_span_id, str) or not parent_span_id.strip()
            ):
                raise TraceFormatError(
                    f"Span '{span_id}' in trace '{trace_id}' has an invalid 'parentSpanId'."
                )

            spans.append(
                Span(
                    span_id=span_id,
                    parent_span_id=parent_span_id,
                    service=service,
                )
            )

        traces.append(Trace(trace_id=trace_id, spans=tuple(spans)))

    return traces


def extract_chains(trace: Trace) -> list[Chain]:
    """Reconstruct all root-to-leaf call chains from a trace regardless of span order (FR2).

    Raises TraceFormatError if the trace has no spans, duplicate span IDs,
    no root span, more than one root span, an unknown parentSpanId, or a cycle.
    """
    if not trace.spans:
        raise TraceFormatError(f"Trace '{trace.trace_id}' has no spans (no root span).")

    span_by_id: dict[str, Span] = {}
    for span in trace.spans:
        if span.span_id in span_by_id:
            raise TraceFormatError(
                f"Trace '{trace.trace_id}' contains duplicate spanId '{span.span_id}'."
            )
        span_by_id[span.span_id] = span

    roots: list[Span] = []
    children: dict[str, list[Span]] = defaultdict(list)

    for span in trace.spans:
        if span.parent_span_id is None:
            roots.append(span)
        else:
            if span.parent_span_id not in span_by_id:
                raise TraceFormatError(
                    f"Trace '{trace.trace_id}' span '{span.span_id}' references "
                    f"non-existent parentSpanId '{span.parent_span_id}'."
                )
            if span.parent_span_id == span.span_id:
                raise TraceFormatError(
                    f"Trace '{trace.trace_id}' contains a self-cycle at span '{span.span_id}'."
                )
            children[span.parent_span_id].append(span)

    if len(roots) == 0:
        raise TraceFormatError(
            f"Trace '{trace.trace_id}' has no root span (possible cycle)."
        )
    if len(roots) > 1:
        root_ids = ", ".join(sorted(r.span_id for r in roots))
        raise TraceFormatError(
            f"Trace '{trace.trace_id}' has multiple root spans: {root_ids}."
        )

    root = roots[0]
    chains: list[Chain] = []
    visited: set[str] = set()
    active_path: set[str] = set()

    def _dfs(current: Span, service_path: list[str]) -> None:
        if current.span_id in active_path:
            raise TraceFormatError(
                f"Trace '{trace.trace_id}' contains a parent cycle involving '{current.span_id}'."
            )
        active_path.add(current.span_id)
        visited.add(current.span_id)

        next_spans = children.get(current.span_id, [])
        if not next_spans:
            chains.append(tuple(service_path))
        else:
            for child in sorted(next_spans, key=lambda s: (s.service, s.span_id)):
                _dfs(child, [*service_path, child.service])

        active_path.remove(current.span_id)

    _dfs(root, [root.service])

    if len(visited) != len(span_by_id):
        unreachable = sorted(set(span_by_id) - visited)
        raise TraceFormatError(
            f"Trace '{trace.trace_id}' contains a cycle or disconnected spans: {unreachable}."
        )

    return sorted(chains)


def extract_all_chains(traces: Iterable[Trace]) -> list[Chain]:
    """Extract all root-to-leaf call chains from an iterable of traces."""
    all_chains: list[Chain] = []
    for trace in traces:
        all_chains.extend(extract_chains(trace))
    return all_chains
