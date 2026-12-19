"""Evaluation test suite (E1–E6) for Week 2 experimental functionality (FR6, AC9–AC10).

Categories:
- 2 typical  (E1, E2)
- 2 boundary (E3, E4)
- 2 invalid  (E5, E6)
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pathpolicy.policy import ChainPolicy
from pathpolicy.traces import extract_all_chains, load_traces
from pathpolicy.updater import propose_update

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _load_v1_policy() -> ChainPolicy:
    v1_chains = extract_all_chains(load_traces(DATA_DIR / "traces_v1.json"))
    return ChainPolicy.from_chains(v1_chains)


# ---------------------------------------------------------------------------
# Typical cases (E1, E2)
# ---------------------------------------------------------------------------


def test_e1_typical_v1_to_v2_classification() -> None:
    """E1 (AC9): v1 -> v2 classifies auto_removed, pending_approval, and suspicious."""
    policy = _load_v1_policy()
    v2_chains = extract_all_chains(load_traces(DATA_DIR / "traces_v2.json"))

    proposal = propose_update(
        policy,
        v2_chains,
        DATA_DIR / "manifests_v1.yaml",
        DATA_DIR / "manifests_v2.yaml",
    )

    # All v1 chains containing removed 'adservice' are auto_removed
    ad_chains = {c for c in policy.allowed_chains if "adservice" in c}
    assert len(ad_chains) > 0
    assert set(proposal.auto_removed) == ad_chains

    # New chain explained by updated checkoutservice + added fraudservice -> pending_approval
    pending_map = {
        tuple(item.chain): list(item.changed_services)
        for item in proposal.pending_approval
    }
    expected_new = ("frontend", "checkoutservice", "fraudservice")
    assert expected_new in pending_map
    assert pending_map[expected_new] == ["checkoutservice", "fraudservice"]

    # New chain with no updated/added service -> suspicious
    assert ("frontend", "cartservice", "emailservice") in set(proposal.suspicious)


def test_e2_typical_immutability_and_no_auto_widening() -> None:
    """E2 (AC10): propose_update never mutates policy and never widens allowed chains."""
    policy = _load_v1_policy()
    snapshot_before = frozenset(policy.allowed_chains)
    v2_chains = extract_all_chains(load_traces(DATA_DIR / "traces_v2.json"))

    proposal = propose_update(
        policy,
        v2_chains,
        DATA_DIR / "manifests_v1.yaml",
        DATA_DIR / "manifests_v2.yaml",
    )

    # Input policy is completely unchanged
    assert policy.allowed_chains == snapshot_before
    assert ("frontend", "checkoutservice", "fraudservice") not in policy.allowed_chains
    assert ("frontend", "cartservice", "emailservice") not in policy.allowed_chains

    # If a narrowed allowed set is returned, it must strictly be a subset of the original
    if hasattr(proposal, "resulting_allowed"):
        resulting = set(proposal.resulting_allowed)
        assert resulting <= snapshot_before
        assert resulting == snapshot_before - set(proposal.auto_removed)


# ---------------------------------------------------------------------------
# Boundary cases (E3, E4)
# ---------------------------------------------------------------------------


def test_e3_boundary_empty_new_chains_and_identical_manifests() -> None:
    """E3: Empty new_chains and identical manifests produce an empty proposal without errors."""
    policy = _load_v1_policy()
    proposal = propose_update(
        policy,
        [],
        DATA_DIR / "manifests_v1.yaml",
        DATA_DIR / "manifests_v1.yaml",
    )

    assert list(proposal.auto_removed) == []
    assert list(proposal.pending_approval) == []
    assert list(proposal.suspicious) == []


def test_e4_boundary_duplicates_and_order_determinism() -> None:
    """E4: Duplicate chains and reversed input order produce identical deterministic output."""
    policy = _load_v1_policy()
    v2_chains = extract_all_chains(load_traces(DATA_DIR / "traces_v2.json"))

    p1 = propose_update(
        policy,
        v2_chains,
        DATA_DIR / "manifests_v1.yaml",
        DATA_DIR / "manifests_v2.yaml",
    )
    p2 = propose_update(
        policy,
        list(reversed(v2_chains)) + list(v2_chains),
        DATA_DIR / "manifests_v1.yaml",
        DATA_DIR / "manifests_v2.yaml",
    )

    assert tuple(p1.auto_removed) == tuple(p2.auto_removed)
    assert tuple(p1.pending_approval) == tuple(p2.pending_approval)
    assert tuple(p1.suspicious) == tuple(p2.suspicious)


# ---------------------------------------------------------------------------
# Invalid input cases (E5, E6)
# ---------------------------------------------------------------------------


def test_e5_invalid_malformed_yaml_manifest(tmp_path: Path) -> None:
    """E5: Broken YAML manifest file raises ValueError."""
    bad_yaml = tmp_path / "broken.yaml"
    bad_yaml.write_text("apiVersion: apps/v1\nkind: [unclosed", encoding="utf-8")

    policy = _load_v1_policy()
    with pytest.raises(ValueError):
        propose_update(policy, [], DATA_DIR / "manifests_v1.yaml", bad_yaml)


def test_e6_invalid_deployment_missing_image(tmp_path: Path) -> None:
    """E6: Deployment container without 'image' raises ValueError."""
    bad_manifest = tmp_path / "no_image.yaml"
    bad_manifest.write_text(
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: frontend\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: server\n",
        encoding="utf-8",
    )

    policy = _load_v1_policy()
    with pytest.raises(ValueError):
        propose_update(policy, [], DATA_DIR / "manifests_v1.yaml", bad_manifest)
