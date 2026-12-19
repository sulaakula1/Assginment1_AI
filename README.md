# PathPolicy — Version-Aware Microservice Call-Chain Access Control Prototype

## 1. Project Overview & Research Problem

In microservice architectures, pairwise inter-service access rules (`"service A may call service B"`) cannot detect multi-hop attacks or *confused deputy* chains in which every individual hop is allowed, yet the full call chain violates security intent. Full-chain (path-aware) policies close this gap, but the set of legitimate call chains changes whenever services are updated, added, or removed.

**PathPolicy** is a deterministic, offline Python prototype that:
- **(Week 1 — Initial Functionality):** Loads OpenTelemetry-style distributed traces from JSON, reconstructs full root-to-leaf call chains, builds both `PairwisePolicy` and `ChainPolicy`, evaluates chains with human-readable reasons, and computes block / false-block rates via a CLI tool.
- **(Week 2 — Experimental Functionality, unimplemented in Week 1):** Proposes version-aware policy updates (`propose_update`) by correlating newly observed call chains with Kubernetes Deployment manifest changes (auto-narrowing removed services, routing version-explained new chains to `pending_approval`, and flagging unexplained new chains as `suspicious`).

---

## 2. Project Structure

```text
.
├── README.md
├── requirements.txt
├── pathpolicy/
│   ├── __init__.py        # Public package exports
│   ├── models.py          # Core data models & exceptions (Span, Decision, TraceFormatError, ...)
│   ├── traces.py          # FR1–FR2: JSON trace loader & root-to-leaf chain extractor
│   ├── policy.py          # FR3–FR4: PairwisePolicy & ChainPolicy builders and evaluators
│   └── evaluate.py        # FR5: Metrics calculation & CLI (`python -m pathpolicy.evaluate`)
├── data/
│   ├── traces_v1.json     # Normal traces for application v1
│   ├── traces_v2.json     # Traces observed after v1 -> v2 rollout
│   ├── attacks.json       # 5 attack traces (including 2 multi-hop / confused-deputy attacks)
│   ├── manifests_v1.yaml  # Kubernetes Deployment manifests for v1
│   └── manifests_v2.yaml  # Kubernetes Deployment manifests for v2
├── tests/
│   └── test_dev.py        # Development test cases (D1–D6) and AC1–AC8 verification
├── experiments/
│   ├── exp_a/             # Week 2 Experiment A (Minimal Context) artifacts
│   └── exp_b/             # Week 2 Experiment B (Extended Context) artifacts
└── docs/
    └── dev_log.md         # Development Log (Task 5)
```

---

## 3. Input / Output Data Formats

### Trace JSON Format (`data/traces_v1.json`, `traces_v2.json`, `attacks.json`)
```json
{
  "traces": [
    {
      "traceId": "checkout-1",
      "spans": [
        {"spanId": "s1", "parentSpanId": null, "service": "frontend"},
        {"spanId": "s2", "parentSpanId": "s1", "service": "checkoutservice"},
        {"spanId": "s3", "parentSpanId": "s2", "service": "paymentservice"}
      ]
    }
  ]
}
```
- Each trace must have a `spans` list with exactly one root span (`parentSpanId` is `null` or omitted).
- Every span must have non-empty string fields `spanId` and `service`.
- Any `parentSpanId` (when not `null`) must reference an existing `spanId` in the same trace without cycles.
- Invalid JSON, missing `traces` key, missing required fields, missing/multiple roots, unknown parents, or cycles raise `TraceFormatError`.

### Kubernetes Manifest Format (`data/manifests_v1.yaml`, `manifests_v2.yaml`)
Standard multi-document Kubernetes Deployment YAML separated by `---`:
```yaml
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
```
The service name is taken from `metadata.name` and its version is taken from `spec.template.spec.containers[0].image` (tag or full image string).

### Core Types
- `Chain = tuple[str, ...]` — e.g. `("frontend", "checkoutservice", "paymentservice")`.
- `Decision(allowed: bool, reason: str)` — returned by `policy.evaluate(chain)`.

---

## 4. Installation & Usage

### Prerequisites
- Python 3.11+
- Dependencies: `PyYAML`, `pytest`

```bash
pip install -r requirements.txt
```

### Run Development Tests
```bash
python -m pytest -v
```

### Run CLI Evaluation
Check false-block rate on normal v1 traffic:
```bash
python -m pathpolicy.evaluate --train data/traces_v1.json --test data/traces_v1.json
```

Check block rate on attack traffic:
```bash
python -m pathpolicy.evaluate --train data/traces_v1.json --test data/attacks.json
```
