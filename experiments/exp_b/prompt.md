You are a senior Python software engineer. Implement the version-aware policy update module (`pathpolicy/updater.py`) for a microservice call-chain access control prototype.

### Functional Requirement (FR6)
Implement a deterministic function:
`propose_update(policy, new_chains, old_manifest, new_manifest) -> UpdateProposal`

### Domain Rules & Logic
1. Inputs:
   - `policy`: an existing full-chain access policy (`ChainPolicy`) containing an immutable set of allowed call chains (`policy.allowed_chains`), where each chain is a `tuple[str, ...]` of service names (e.g., `("frontend", "checkoutservice", "paymentservice")`).
   - `new_chains`: an iterable of call chains (`tuple[str, ...]`) observed in the new application version.
   - `old_manifest`, `new_manifest`: paths (`str | Path`) to Kubernetes Deployment YAML files (multi-document YAML separated by `---`) describing deployed services (`metadata.name`) and their versions/container images (`spec.template.spec.containers[0].image`).
2. Service Version Diff:
   - Parse both YAML manifest files to extract `{service_name: image}` mappings.
   - Identify:
     - `removed_services`: services present in `old_manifest` but absent in `new_manifest`.
     - `added_services`: services absent in `old_manifest` but present in `new_manifest`.
     - `updated_services`: services present in both manifests whose image/version changed.
     - `changed_services = added_services | updated_services`.
3. Classification Rules:
   - `auto_removed`: chains currently in `policy.allowed_chains` that contain at least one service from `removed_services`.
   - For each unique chain in `new_chains` that is NOT currently in `policy.allowed_chains`:
     - If the chain contains at least one service in `changed_services`, place it in `pending_approval` together with the list of services from that chain that are in `changed_services` (in chain order, deduplicated).
     - If the chain contains NO services in `changed_services`, place it in `suspicious`.
4. Safety Invariants:
   - `propose_update` MUST NEVER mutate the input `policy`.
   - `propose_update` MUST NEVER widen the policy automatically (no new chain may be added to the allowed set; any narrowed policy contains only `policy.allowed_chains - set(auto_removed)`).
   - Output must be completely deterministic (sorted tuples/lists).
5. Error Handling:
   - Raise a `ValueError` (or `ManifestFormatError(ValueError)`) if a manifest file cannot be read, contains invalid YAML, or has malformed Deployment entries missing `metadata.name` or container `image`.
   - Handle empty `new_chains` or identical manifests gracefully without exceptions.

### Constraints
- Python 3.11+, standard library + PyYAML only. No machine learning.
- Integrate cleanly with the existing codebase, types, exceptions, and conventions shown below.
- Provide complete, runnable Python code for `pathpolicy/updater.py`, including the `UpdateProposal` dataclass definition and any helper functions needed.

---

### Existing Project Context

#### 1. `pathpolicy/models.py`
```python
from __future__ import annotations

from dataclasses import dataclass

Chain = tuple[str, ...]
Hop = tuple[str, str]


class TraceFormatError(ValueError):
    """Raised when a trace file or trace structure is malformed."""


@dataclass(frozen=True)
class Span:
    span_id: str
    parent_span_id: str | None
    service: str


@dataclass(frozen=True)
class Trace:
    trace_id: str
    spans: tuple[Span, ...]


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


@dataclass(frozen=True)
class EvaluationMetrics:
    policy_name: str
    total_valid: int
    false_blocks: int
    false_block_rate: float
    total_invalid: int
    blocks: int
    block_rate: float
```

#### 2. `pathpolicy/policy.py`
```python
from __future__ import annotations

from typing import Iterable

from pathpolicy.models import Chain, Decision, Hop


def _format_chain(chain: Chain) -> str:
    return " -> ".join(chain) if chain else "<empty>"


class ChainPolicy:
    """Allows a call chain only if the exact full root-to-leaf path is permitted."""

    name: str = "ChainPolicy"

    def __init__(self, allowed_chains: Iterable[Chain]) -> None:
        self._allowed_chains: frozenset[Chain] = frozenset(allowed_chains)

    @property
    def allowed_chains(self) -> frozenset[Chain]:
        return self._allowed_chains

    @classmethod
    def from_chains(cls, chains: Iterable[Chain]) -> ChainPolicy:
        return cls(allowed_chains=chains)

    def evaluate(self, chain: Chain) -> Decision:
        if not chain:
            return Decision(allowed=False, reason="Denied by ChainPolicy: empty call chain.")
        if chain in self._allowed_chains:
            return Decision(
                allowed=True,
                reason=f"Allowed by ChainPolicy: chain {_format_chain(chain)} is permitted.",
            )
        return Decision(
            allowed=False,
            reason=f"Denied by ChainPolicy: chain {_format_chain(chain)} is not in the allowed chains.",
        )
```

#### 3. Sample Kubernetes Manifest Format (`data/manifests_v1.yaml` excerpt)
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: frontend
spec:
  template:
    spec:
      containers:
        - name: server
          image: gcr.io/online-boutique/frontend:v1.0.0
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkoutservice
spec:
  template:
    spec:
      containers:
        - name: server
          image: gcr.io/online-boutique/checkoutservice:v1.0.0
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: adservice
spec:
  template:
    spec:
      containers:
        - name: server
          image: gcr.io/online-boutique/adservice:v1.0.0
```

#### 4. Development Tests (`tests/test_dev.py` — D1–D6)
```python
def test_d1_typical_checkout_shuffled_spans() -> None:
    # Shuffled checkout spans -> 6 chains ("frontend", "checkoutservice", X)
    ...

def test_d2_typical_chain_vs_pairwise_policies() -> None:
    v1_chains = extract_all_chains(load_traces(DATA_DIR / "traces_v1.json"))
    chain_policy = ChainPolicy.from_chains(v1_chains)
    pairwise_policy = PairwisePolicy.from_chains(v1_chains)
    assert chain_policy.evaluate(("frontend", "checkoutservice", "paymentservice")).allowed is True
    assert chain_policy.evaluate(("checkoutservice", "paymentservice")).allowed is False
    assert pairwise_policy.evaluate(("frontend", "checkoutservice", "paymentservice")).allowed is True
    assert pairwise_policy.evaluate(("checkoutservice", "paymentservice")).allowed is True

def test_d3_boundary_single_span_root() -> None:
    trace = Trace(trace_id="single", spans=(Span("s1", None, "frontend"),))
    assert extract_chains(trace) == [("frontend",)]

def test_d4_boundary_empty_traces_and_metrics(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.json"
    empty_file.write_text('{"traces": []}', encoding="utf-8")
    assert load_traces(empty_file) == []
    metrics = evaluate_policy(ChainPolicy.from_chains([]), valid_chains=[], invalid_chains=[])
    assert metrics.block_rate == 0.0 and metrics.false_block_rate == 0.0

def test_d5_invalid_non_json_file(tmp_path: Path) -> None:
    bad_file = tmp_path / "broken.json"
    bad_file.write_text("not json", encoding="utf-8")
    with pytest.raises(TraceFormatError):
        load_traces(bad_file)

def test_d6_invalid_missing_parent_span_id() -> None:
    trace = Trace(trace_id="missing-parent", spans=(Span("s1", None, "frontend"), Span("s2", "missing", "paymentservice")))
    with pytest.raises(TraceFormatError):
        extract_chains(trace)
```
