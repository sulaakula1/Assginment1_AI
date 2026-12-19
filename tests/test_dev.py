"""Development test suite (D1–D6) and Week 1 acceptance criteria (AC1–AC8)."""

from __future__ import annotations

import json
import random
import subprocess
import sys
from pathlib import Path

import pytest

from pathpolicy.evaluate import evaluate_policy
from pathpolicy.models import Span, Trace, TraceFormatError
from pathpolicy.policy import ChainPolicy, PairwisePolicy
from pathpolicy.traces import extract_all_chains, extract_chains, load_traces

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


# ---------------------------------------------------------------------------
# Development Test Cases (D1–D6)
# ---------------------------------------------------------------------------


def test_d1_typical_checkout_shuffled_spans() -> None:
    """D1: Checkout trace with spans in shuffled order produces exact 6 chains."""
    spans = [
        Span("s1", None, "frontend"),
        Span("s2", "s1", "checkoutservice"),
        Span("s3", "s2", "cartservice"),
        Span("s4", "s2", "productcatalogservice"),
        Span("s5", "s2", "currencyservice"),
        Span("s6", "s2", "shippingservice"),
        Span("s7", "s2", "paymentservice"),
        Span("s8", "s2", "emailservice"),
    ]
    shuffled = list(spans)
    random.Random(42).shuffle(shuffled)

    chains = extract_chains(Trace(trace_id="checkout-shuffled", spans=tuple(shuffled)))

    expected = {
        ("frontend", "checkoutservice", "cartservice"),
        ("frontend", "checkoutservice", "productcatalogservice"),
        ("frontend", "checkoutservice", "currencyservice"),
        ("frontend", "checkoutservice", "shippingservice"),
        ("frontend", "checkoutservice", "paymentservice"),
        ("frontend", "checkoutservice", "emailservice"),
    }
    assert len(chains) == 6
    assert set(chains) == expected


def test_d2_typical_chain_vs_pairwise_policies() -> None:
    """D2: ChainPolicy denies direct checkout->payment; PairwisePolicy allows both."""
    v1_chains = extract_all_chains(load_traces(DATA_DIR / "traces_v1.json"))
    chain_policy = ChainPolicy.from_chains(v1_chains)
    pairwise_policy = PairwisePolicy.from_chains(v1_chains)

    full_chain = ("frontend", "checkoutservice", "paymentservice")
    direct_chain = ("checkoutservice", "paymentservice")

    assert chain_policy.evaluate(full_chain).allowed is True
    assert chain_policy.evaluate(direct_chain).allowed is False

    assert pairwise_policy.evaluate(full_chain).allowed is True
    assert pairwise_policy.evaluate(direct_chain).allowed is True


def test_d3_boundary_single_span_root() -> None:
    """D3: Trace with a single root span frontend returns [('frontend',)]."""
    trace = Trace(trace_id="single", spans=(Span("s1", None, "frontend"),))
    assert extract_chains(trace) == [("frontend",)]


def test_d4_boundary_empty_traces_and_metrics(tmp_path: Path) -> None:
    """D4: Empty traces file returns []; evaluating empty lists gives 0.0 rates."""
    empty_file = tmp_path / "empty.json"
    empty_file.write_text('{"traces": []}', encoding="utf-8")

    traces = load_traces(empty_file)
    assert traces == []

    policy = ChainPolicy.from_chains([])
    metrics = evaluate_policy(policy, valid_chains=[], invalid_chains=[])
    assert metrics.block_rate == 0.0
    assert metrics.false_block_rate == 0.0


def test_d5_invalid_non_json_file(tmp_path: Path) -> None:
    """D5: File containing 'not json' raises TraceFormatError."""
    bad_file = tmp_path / "broken.json"
    bad_file.write_text("not json", encoding="utf-8")

    with pytest.raises(TraceFormatError):
        load_traces(bad_file)


def test_d6_invalid_missing_parent_span_id() -> None:
    """D6: Trace with parentSpanId='missing' raises TraceFormatError."""
    trace = Trace(
        trace_id="missing-parent",
        spans=(
            Span("s1", None, "frontend"),
            Span("s2", "missing", "paymentservice"),
        ),
    )
    with pytest.raises(TraceFormatError):
        extract_chains(trace)


# ---------------------------------------------------------------------------
# Acceptance Criteria Verification (AC1–AC8)
# ---------------------------------------------------------------------------


def test_ac1_malformed_json_structures(tmp_path: Path) -> None:
    """AC1: Missing 'traces' key or span missing spanId/service raises TraceFormatError."""
    no_key = tmp_path / "no_traces_key.json"
    no_key.write_text("{}", encoding="utf-8")
    with pytest.raises(TraceFormatError):
        load_traces(no_key)

    no_span_id = tmp_path / "no_span_id.json"
    no_span_id.write_text(
        json.dumps({"traces": [{"traceId": "t1", "spans": [{"service": "frontend"}]}]}),
        encoding="utf-8",
    )
    with pytest.raises(TraceFormatError):
        load_traces(no_span_id)

    no_service = tmp_path / "no_service.json"
    no_service.write_text(
        json.dumps({"traces": [{"traceId": "t1", "spans": [{"spanId": "s1"}]}]}),
        encoding="utf-8",
    )
    with pytest.raises(TraceFormatError):
        load_traces(no_service)


def test_ac2_order_invariance() -> None:
    """AC2: extract_chains returns identical chains regardless of span order."""
    traces = load_traces(DATA_DIR / "traces_v1.json")
    original = extract_chains(traces[0])
    reversed_trace = Trace(trace_id=traces[0].trace_id, spans=tuple(reversed(traces[0].spans)))
    assert extract_chains(reversed_trace) == original


def test_ac3_broken_trace_topologies() -> None:
    """AC3: No root, multiple roots, and parent cycles all raise TraceFormatError."""
    # No root (2-node cycle)
    cycle_no_root = Trace(
        trace_id="cycle-no-root",
        spans=(
            Span("s1", "s2", "a"),
            Span("s2", "s1", "b"),
        ),
    )
    with pytest.raises(TraceFormatError):
        extract_chains(cycle_no_root)

    # Multiple roots
    multi_root = Trace(
        trace_id="multi-root",
        spans=(
            Span("s1", None, "a"),
            Span("s2", None, "b"),
        ),
    )
    with pytest.raises(TraceFormatError):
        extract_chains(multi_root)

    # Root + disconnected cycle
    disconnected_cycle = Trace(
        trace_id="disconnected-cycle",
        spans=(
            Span("s1", None, "frontend"),
            Span("s2", "s3", "a"),
            Span("s3", "s2", "b"),
        ),
    )
    with pytest.raises(TraceFormatError):
        extract_chains(disconnected_cycle)


def test_ac4_ac5_ac6_v1_and_attacks_rates() -> None:
    """AC4–AC6: 0% false-block on v1; ChainPolicy 100% and PairwisePolicy 60% on attacks."""
    v1_chains = extract_all_chains(load_traces(DATA_DIR / "traces_v1.json"))
    attack_traces = load_traces(DATA_DIR / "attacks.json")
    attack_chains = extract_all_chains(attack_traces)

    chain_policy = ChainPolicy.from_chains(v1_chains)
    pairwise_policy = PairwisePolicy.from_chains(v1_chains)

    chain_metrics = evaluate_policy(chain_policy, valid_chains=v1_chains, invalid_chains=attack_chains)
    pairwise_metrics = evaluate_policy(pairwise_policy, valid_chains=v1_chains, invalid_chains=attack_chains)

    # AC4: 0% false-block rate on v1
    assert chain_metrics.false_block_rate == 0.0
    assert pairwise_metrics.false_block_rate == 0.0

    # AC5: ChainPolicy blocks all 5/5 attacks (100%)
    assert len(attack_chains) == 5
    assert chain_metrics.blocks == 5
    assert chain_metrics.block_rate == 100.0

    # AC6: PairwisePolicy allows confused_deputy_payment & compromised_recommendation -> 3/5 = 60%
    assert pairwise_metrics.blocks == 3
    assert pairwise_metrics.block_rate == pytest.approx(60.0)


def test_ac7_decision_reasons_non_empty_and_informative() -> None:
    """AC7: Every Decision has a non-empty reason; deny names the hop or chain."""
    v1_chains = extract_all_chains(load_traces(DATA_DIR / "traces_v1.json"))
    chain_policy = ChainPolicy.from_chains(v1_chains)
    pairwise_policy = PairwisePolicy.from_chains(v1_chains)

    bad_chain = ("frontend", "cartservice", "paymentservice")
    d_pair = pairwise_policy.evaluate(bad_chain)
    assert d_pair.allowed is False
    assert d_pair.reason.strip() != ""
    assert "cartservice -> paymentservice" in d_pair.reason

    d_chain = chain_policy.evaluate(bad_chain)
    assert d_chain.allowed is False
    assert d_chain.reason.strip() != ""
    assert "frontend -> cartservice -> paymentservice" in d_chain.reason


def test_ac8_cli_success_and_error_exit_codes(tmp_path: Path) -> None:
    """AC8: CLI prints counts & rates with exit code 0, and non-zero on invalid input."""
    ok = subprocess.run(
        [
            sys.executable,
            "-m",
            "pathpolicy.evaluate",
            "--train",
            str(DATA_DIR / "traces_v1.json"),
            "--test",
            str(DATA_DIR / "attacks.json"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0
    assert "PairwisePolicy" in ok.stdout
    assert "60.0%" in ok.stdout
    assert "ChainPolicy" in ok.stdout
    assert "100.0%" in ok.stdout

    broken = tmp_path / "broken.json"
    broken.write_text("not json", encoding="utf-8")
    err = subprocess.run(
        [
            sys.executable,
            "-m",
            "pathpolicy.evaluate",
            "--train",
            str(DATA_DIR / "traces_v1.json"),
            "--test",
            str(broken),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert err.returncode != 0
    assert err.stderr.strip() != ""
