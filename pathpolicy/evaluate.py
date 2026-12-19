"""FR5: Policy evaluation metrics and CLI entry point."""

from __future__ import annotations

import argparse
import sys
from typing import Iterable, Protocol

from pathpolicy.models import Chain, Decision, EvaluationMetrics, TraceFormatError
from pathpolicy.policy import ChainPolicy, PairwisePolicy
from pathpolicy.traces import extract_all_chains, load_traces


class Policy(Protocol):
    name: str

    def evaluate(self, chain: Chain) -> Decision: ...


def compute_rate(count: int, total: int) -> float:
    """Return percentage in [0.0, 100.0]; returns 0.0 when total is 0."""
    if total == 0:
        return 0.0
    return (count / total) * 100.0


def evaluate_policy(
    policy: Policy,
    valid_chains: Iterable[Chain] = (),
    invalid_chains: Iterable[Chain] = (),
) -> EvaluationMetrics:
    """Compute block rate (on invalid chains) and false-block rate (on valid chains)."""
    valid_list = list(valid_chains)
    invalid_list = list(invalid_chains)

    false_blocks = sum(1 for chain in valid_list if not policy.evaluate(chain).allowed)
    blocks = sum(1 for chain in invalid_list if not policy.evaluate(chain).allowed)

    return EvaluationMetrics(
        policy_name=policy.name,
        total_valid=len(valid_list),
        false_blocks=false_blocks,
        false_block_rate=compute_rate(false_blocks, len(valid_list)),
        total_invalid=len(invalid_list),
        blocks=blocks,
        block_rate=compute_rate(blocks, len(invalid_list)),
    )


def _format_cli_report(policy: Policy, test_chains: list[Chain]) -> str:
    total = len(test_chains)
    blocked = sum(1 for chain in test_chains if not policy.evaluate(chain).allowed)
    allowed = total - blocked
    rate = compute_rate(blocked, total)
    return (
        f"{policy.name}:\n"
        f"  Total chains:     {total}\n"
        f"  Allowed:          {allowed}\n"
        f"  Blocked:          {blocked}\n"
        f"  Block rate:       {rate:.1f}%\n"
        f"  False-block rate: {rate:.1f}% (if test set is valid traffic)"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m pathpolicy.evaluate",
        description="Build pairwise and full-chain policies from --train and evaluate on --test.",
    )
    parser.add_argument(
        "--train",
        required=True,
        help="Path to normal training traces JSON file.",
    )
    parser.add_argument(
        "--test",
        required=True,
        help="Path to test traces JSON file.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        train_traces = load_traces(args.train)
        train_chains = extract_all_chains(train_traces)
        test_traces = load_traces(args.test)
        test_chains = extract_all_chains(test_traces)
    except TraceFormatError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    pairwise = PairwisePolicy.from_chains(train_chains)
    chain_policy = ChainPolicy.from_chains(train_chains)

    print(_format_cli_report(pairwise, test_chains))
    print()
    print(_format_cli_report(chain_policy, test_chains))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
