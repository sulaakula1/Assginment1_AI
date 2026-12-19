# Practical Assignment 1: Context Engineering & AI-Assisted Development

**Project:** PathPolicy — Version-Aware Microservice Call-Chain Access Control Prototype  
**Student:** Sultan Burambay  
**Course:** AI-Assisted Software Development  
**Type:** Individual Research Project (Connected to Master's Thesis)  
**AI Model Evaluated:** Claude Opus 5.5 Medium  
**Week 1 Baseline Git Commit:** `c6f29e9e38be9e478c8e718a75302351b7903298` (`week1-baseline`)  
**Date:** December 2026  

---

## 1. Project Description

### 1.1 Overview
Modern cloud-native applications are commonly built as microservice architectures where a single user request traverses multiple interconnected services. Under Zero Trust principles [1], access to every internal resource must be verified explicitly. In practice, many service-mesh and network policies enforce **pairwise** rules of the form *"service A may call service B"*. However, pairwise authorization inspects only the immediate caller and callee, ignoring the preceding invocation history.

**PathPolicy** is a deterministic, offline Python research prototype developed as the foundation for a Master's thesis on protecting inter-service interactions in distributed, cloud, and microservice architectures. It learns both pairwise and full-chain (path-aware) access policies from OpenTelemetry-style distributed traces, evaluates call chains with human-readable explanations, quantifies security effectiveness (block rate and false-block rate), and—as its Week 2 experimental feature—proposes version-aware policy updates by correlating newly observed call chains with Kubernetes Deployment manifest changes.

### 1.2 Research Problem
When an attacker compromises an intermediate service or exploits a *confused deputy*, they can invoke a protected downstream service along a chain in which every individual hop is permitted by pairwise rules, yet the complete path violates security policy. As demonstrated in the eMicro study [2], pairwise checks on 6-hop microservice call chains from Alibaba and Uber traces correctly classified only 0.3% and 0.1% of chains respectively, whereas full-path verification achieved 100% classification accuracy.

Enforcing full-chain policies introduces a lifecycle maintenance problem: whenever services are updated, added, or removed, the set of legitimate call chains changes. Manual policy maintenance is slow and error-prone, causing false blocks on legitimate post-release traffic, while blind automatic widening of access rules creates security risks (allowing an attacker's new path to be silently whitelisted).

Therefore, this prototype investigates two complementary problems:
1. **Domain problem (Master's thesis):** Automating policy update *proposals* from distributed traces and Kubernetes service-version manifests under a strict **narrow-only automation** model—automatically removing obsolete chains for deleted services, routing version-explained new chains to human approval (`pending_approval`), and flagging unexplained new chains as `suspicious`.
2. **AI-Assisted Software Engineering problem (PA1 central research question):** *How does providing additional project context affect the correctness, defect count, and development time of AI-generated source code for the version-aware policy update module (`FR6`)?*

---

## 2. Requirements & Acceptance Criteria

### 2.1 Development Objective, Inputs, Outputs, and Constraints
- **Development objective:** Build a modular Python prototype (`pathpolicy`) with at least three distinct interacting components that learns pairwise and full-chain policies from traces, evaluates chains, reports metrics via CLI, and (in Week 2) proposes version-aware policy updates from Kubernetes manifests.
- **Inputs:** OpenTelemetry-style JSON trace files (`data/traces_v1.json`, `data/traces_v2.json`, `data/attacks.json`) and multi-document Kubernetes Deployment YAML manifests (`data/manifests_v1.yaml`, `data/manifests_v2.yaml`).
- **Outputs:** Reconstructed root-to-leaf call chains (`tuple[str, ...]`), `Decision(allowed, reason)` per chain, block rate and false-block rate percentages via CLI, and in Week 2 an `UpdateProposal` containing `auto_removed`, `pending_approval`, and `suspicious` chains.
- **Technologies and constraints:** Python 3.11+, `PyYAML`, `pytest`, `Git`. Offline deterministic processing (no live Kubernetes cluster in PA1; no machine learning).

### 2.2 Functional Requirements
- **Week 1 (Initial Functionality):**
  - **FR1:** Load traces from JSON; reject malformed input with `TraceFormatError`.
  - **FR2:** Reconstruct all root-to-leaf call chains from spans given in any order.
  - **FR3:** Build a pairwise policy (`PairwisePolicy`) and a full-chain policy (`ChainPolicy`) from normal traces.
  - **FR4:** Decide allow/deny for a chain with a human-readable `Decision(allowed, reason)`.
  - **FR5:** Compute block rate and false-block rate; print them from a CLI tool (`python -m pathpolicy.evaluate`).
- **Week 2 (Experimental Functionality — unimplemented in Week 1):**
  - **FR6:** `propose_update(policy, new_chains, old_manifest, new_manifest)` returns an `UpdateProposal`: chains containing removed services go to `auto_removed`; new chains explained by updated/added services go to `pending_approval` with the triggering changed services; unexplained new chains go to `suspicious`. The input policy is never mutated and never widened automatically.

### 2.3 Acceptance Criteria (Formulated Independently Before AI Interaction)

| ID | Verifiable Acceptance Criterion | Verification Method |
|---|---|---|
| **AC1** | `load_traces` raises `TraceFormatError` for non-JSON content, missing `traces` key, or a span without `spanId` or `service`. | Unit tests with malformed files |
| **AC2** | `extract_chains` returns the same set of root-to-leaf chains regardless of span order in the file. | Shuffle spans and compare |
| **AC3** | A trace with no root span, more than one root span, a non-existent `parentSpanId`, or a parent cycle raises `TraceFormatError`. | Unit tests per broken topology |
| **AC4** | Both policies built from `traces_v1.json` allow 100% of chains extracted from `traces_v1.json` (false-block rate = 0%). | Unit test & CLI |
| **AC5** | `ChainPolicy` built from v1 blocks all 5 attack traces in `attacks.json` (block rate = 100%). | Unit test & CLI |
| **AC6** | `PairwisePolicy` built from v1 allows `confused_deputy_payment` and `compromised_recommendation` (block rate = 3/5 = 60%). | Unit test & CLI |
| **AC7** | Every `Decision` has a non-empty `reason`; a deny reason names the failing hop or chain. | Unit tests on decisions |
| **AC8** | `python -m pathpolicy.evaluate --train <file> --test <file>` prints counts and rates in %, exits 0 on valid input and non-zero with an error message on invalid input. | Subprocess CLI test |
| **AC9** | *(Week 2)* For v1 → v2: chains containing `adservice` are in `auto_removed`; `("frontend","checkoutservice","fraudservice")` is in `pending_approval` with `["checkoutservice","fraudservice"]`; a new chain with no changed service is in `suspicious`. | Evaluation tests |
| **AC10** | *(Week 2)* `propose_update` never modifies the input policy and never puts a new chain into the allowed set. | Evaluation tests |

### 2.4 Development Test Cases (D1–D6, Shareable with AI in Experiment B)

| ID | Category | Input | Expected Result |
|---|---|---|---|
| **D1** | Typical | Checkout trace (`frontend -> checkoutservice ->` 6 services) with shuffled spans | Exactly 6 chains `("frontend","checkoutservice",X)` |
| **D2** | Typical | Policies built from `traces_v1.json`; chains `("frontend","checkoutservice","paymentservice")` and `("checkoutservice","paymentservice")` | `ChainPolicy`: allow, deny; `PairwisePolicy`: allow, allow |
| **D3** | Boundary | Single-span trace `frontend` with no parent | `[("frontend",)]` |
| **D4** | Boundary | File `{"traces": []}`; evaluate with empty valid and invalid lists | `load_traces` returns `[]`; both rates are `0.0`, no exception |
| **D5** | Invalid | File containing `not json` | Raises `TraceFormatError` |
| **D6** | Invalid | Trace where one span has `parentSpanId="missing"` | Raises `TraceFormatError` |

### 2.5 Evaluation Test Cases (E1–E6, Withheld from AI During Experiments A & B)

| ID | Category | Input | Expected Result |
|---|---|---|---|
| **E1** | Typical | `v1` policy, `traces_v2.json`, `manifests_v1.yaml` → `manifests_v2.yaml` | `adservice` chains in `auto_removed`; `("frontend","checkoutservice","fraudservice")` in `pending_approval` with `["checkoutservice","fraudservice"]`; `("frontend","cartservice","emailservice")` in `suspicious` |
| **E2** | Typical | Snapshot of `policy.allowed_chains` before and after `propose_update` | Input policy unchanged; new chains absent from allowed set; narrowed set (if exposed) equals `allowed - auto_removed` |
| **E3** | Boundary | Empty `new_chains=[]` and identical manifests (`v1` vs `v1`) | Empty `auto_removed`, `pending_approval`, and `suspicious`; no exception |
| **E4** | Boundary | Reversed and duplicated `new_chains` on `v1 -> v2` | Byte-for-byte identical deterministic `UpdateProposal` |
| **E5** | Invalid | Malformed YAML manifest (`kind: [unclosed`) | Raises `ValueError` |
| **E6** | Invalid | Deployment container missing `image` field | Raises `ValueError` |

---

## 3. Project Context & Prototype

### 3.1 Prepared Project Context
Before conducting the Week 2 experiment, the complete project context was compiled and committed to Git (`README.md`, `requirements.txt`, modular source code under `pathpolicy/`, realistic Online Boutique-inspired trace and manifest datasets under `data/`, and the development test suite `tests/test_dev.py`).

### 3.2 Initial Prototype Architecture (Week 1)
The Week 1 baseline (`commit c6f29e9`, tag `week1-baseline`) consists of four cleanly separated Python modules interacting through typed dataclasses and protocols:
1. **`pathpolicy/models.py`:** Defines immutable data structures (`Span`, `Trace`, `Decision`, `EvaluationMetrics`), type aliases (`Chain`, `Hop`), and `TraceFormatError`.
2. **`pathpolicy/traces.py` (FR1–FR2):** Validates JSON syntax and span schemas, checks tree invariants (single root, valid parent references, cycle and disconnected-component detection via DFS), and outputs sorted root-to-leaf chains independent of span order.
3. **`pathpolicy/policy.py` (FR3–FR4):** Implements `PairwisePolicy` (checks every adjacent hop `(A, B)`) and `ChainPolicy` (checks exact membership in an immutable `frozenset[Chain]`), returning informative `Decision` objects.
4. **`pathpolicy/evaluate.py` (FR5):** Computes `block_rate` and `false_block_rate` (safely returning `0.0` on empty inputs) and exposes `python -m pathpolicy.evaluate`.

In strict compliance with Week 1 rules, `FR6` (`pathpolicy/updater.py`) was left completely unimplemented in `week1-baseline`.

### 3.3 Week 1 Verification Results
Running `python -m pytest -v` on `week1-baseline` passed **12/12** tests (D1–D6 and AC1–AC8) in 0.59s. During verification, one minor defect was caught and fixed: an eager import of `pathpolicy.evaluate` in `pathpolicy/__init__.py` triggered a Python `RuntimeWarning` when invoked with `-m`; removing that import eliminated the warning.

CLI evaluation on the Online Boutique v1 dataset confirmed the motivating security gap (Figure 1): both policies achieved **0.0% false-block rate** on `traces_v1.json`, whereas on `attacks.json` `PairwisePolicy` blocked only **3/5 (60.0%)** attacks (missing `confused_deputy_payment` and `compromised_recommendation`) while `ChainPolicy` blocked **5/5 (100.0%)**.

![Prototype Evaluation: Pairwise vs. Full-Chain Access Control](charts/policy_security_comparison.png)

---

## 4. Experimental Setup

### 4.1 Research Question and Hypothesis
- **Research Question:** How does providing additional project context (existing source code, data models, manifest examples, and development tests) affect the correctness, defect count, and total development time of AI-generated code for `FR6` (`propose_update`)?
- **Hypothesis ($H_1$):** Providing extended project context (Experiment B) will yield a higher Test Pass Rate (TPR), fewer distinct defects (ND), and lower Total Development Time (TDT) than providing minimal textual requirements alone (Experiment A), by reducing interface mismatches and edge-case oversights.

### 4.2 Experimental Variables
- **Independent Variable:** Context configuration provided to the AI assistant:
  - **Experiment A (Minimal Context):** Only the textual task description of `FR6`, domain rules, safety invariants, and expected function signature (`experiments/exp_a/prompt.md`). No existing source code, no manifest files, and no development tests were shared.
  - **Experiment B (Extended Context):** The **identical** textual task description supplemented by `pathpolicy/models.py`, `pathpolicy/policy.py`, a sample excerpt of `data/manifests_v1.yaml`, and `tests/test_dev.py` (`experiments/exp_b/prompt.md`).
- **Dependent Variables:**
  - **Test Pass Rate (TPR):** $\text{TPR} = \frac{N_{\text{passed}}}{N_{\text{total}}} \times 100\%$ on the 6 withheld evaluation tests (`E1–E6`).
  - **Number of Identified Defects (ND):** Count of distinct root-cause defects in the first generated solution.
  - **Total Development Time (TDT):** $\text{TDT} = T_{\text{implementation}} + T_{\text{verification}} + T_{\text{correction}}$ (in minutes).
- **Controlled Variables:**
  - Same AI model (**Claude Opus 5.5 Medium**).
  - Same baseline Git commit (`c6f29e9`, `week1-baseline`).
  - Same functional task (`FR6`) and identical core specification wording.
  - Same 6 withheld evaluation tests (`tests/test_eval.py`).
  - Strict protocol controls: independent clean sessions with no conversation history, no automatic filesystem access, and **first response only** (no follow-up correction prompts).

---

## 5. Results & Discussion

### 5.1 Quantitative Results

Both raw implementations (`experiments/exp_a/raw_updater.py` and `experiments/exp_b/raw_updater.py`) were evaluated independently against the 6 withheld evaluation tests (`E1–E6`).

| Metric | Experiment A (Minimal Context) | Experiment B (Extended Context) |
|---|---:|---:|
| Total evaluation tests | 6 | 6 |
| Number of passed tests | 6 | 6 |
| Number of failed tests | 0 | 0 |
| **Test Pass Rate (TPR), %** | **100.0 %** | **100.0 %** |
| **Number of identified defects (ND)** | **0** | **0** |
| Implementation time ($T_{\text{implementation}}$), min | 2.0 | 2.0 |
| Verification time ($T_{\text{verification}}$), min | 1.0 | 1.0 |
| Correction time ($T_{\text{correction}}$), min | 0.0 | 0.0 |
| **Total Development Time (TDT), min** | **3.0** | **3.0** |

![Comparative Evaluation Metrics: Experiment A vs. Experiment B](charts/metrics_comparison.png)

### 5.2 Comparative Analysis (Five Discussion Questions)

1. **How did context affect correctness?**  
   Quantitatively, extended context did not change the Test Pass Rate: both Experiment A and Experiment B achieved **100.0% TPR (6/6)** on the first response. This represents a valid null result with respect to the primary correctness hypothesis ($H_1$). However, inspecting the generated source code revealed meaningful **qualitative and defensive-correctness differences**. Experiment A used duck-typing heuristics (`chains`, `allowed_chains`, `allowed`, `paths`) and silently accepted empty manifests with zero `Deployment` objects (returning `{}`—which in production would erroneously mark *every* service as removed and auto-remove the entire policy). Experiment B aligned directly with `ChainPolicy.allowed_chains`, explicitly rejected empty manifests lacking `Deployment` objects (`ManifestError: no Deployment objects found`), exposed `resulting_allowed` (`allowed - auto_removed`), and added runtime post-condition checks verifying both policy immutability and non-widening.

2. **What defects appeared in each solution?**  
   Zero functional defects (`ND = 0`) were triggered by the 6 evaluation tests (`E1–E6`) in either solution. Both handled v1 → v2 classification, immutability, empty `new_chains`, deterministic ordering under duplicates/reversals, broken YAML syntax, and missing container images without error. At the code-review level, Experiment A exhibited two latent design risks not covered by `E1–E6`: (a) accepting a manifest with zero workloads without raising an error, and (b) omitting an explicit `resulting_allowed` field on `UpdateProposal`.

3. **Which required less time?**  
   Both configurations required identical total development time (**TDT = 3.0 min**: 2.0 min implementation, 1.0 min verification, 0.0 min correction). Note that Experiment B required additional upfront preparation time in Week 1 to assemble and curate the project context (`README.md`, interfaces, dev tests), which is amortized across future tasks rather than counted inside the single-session $T_{\text{implementation}}$.

4. **Which context elements influenced results?**  
   Two factors explain the observed behavior:
   - **Specification precision in Experiment A:** Because the minimal prompt already specified the exact attribute `policy.allowed_chains`, the Kubernetes YAML path `spec.template.spec.containers[0].image`, and the exact classification rules, the frontier model (Claude Opus 5.5 Medium) had sufficient information to satisfy all 6 evaluation tests without seeing the codebase.
   - **Codebase style and manifest examples in Experiment B:** Seeing `pathpolicy/models.py` and `pathpolicy/policy.py` guided Experiment B to adopt consistent `@dataclass(frozen=True, slots=True)` structures, enforce strict `kind: Deployment` validation matching `manifests_v1.yaml`, and include explicit `resulting_allowed` and invariant checks.

5. **What are the experiment's limitations?**  
   - **Small test suite and single task:** Six evaluation tests on one well-scoped module (`FR6`) create a ceiling effect when evaluated with a strong reasoning model.
   - **Single model and single run:** Running one trial per configuration on Claude Opus 5.5 Medium does not capture stochastic variance across runs or differences across weaker/smaller models.
   - **Self-contained minimal prompt:** The minimal prompt already specified the key attribute names (`allowed_chains`), reducing the interface-mismatch penalty that minimal context typically suffers in larger, multi-file repositories.

### 5.3 Solution Selection & Integration
Although both solutions tied on quantitative metrics (`TPR = 100%`, `ND = 0`, `TDT = 3.0 min`), **Experiment B** was selected and integrated into `pathpolicy/updater.py` because it provides stronger safety guarantees (`resulting_allowed` + runtime immutability/non-widening assertions), prevents catastrophic policy wipeout on empty manifests, and matches the `@dataclass(frozen=True)` conventions of `pathpolicy/models.py`. After integration, the complete test suite (`tests/test_dev.py` + `tests/test_eval.py`) passed **18/18 tests** in 0.94s.

---

## 6. Conclusion

This assignment demonstrated both the practical value of path-aware microservice access control and an empirical evaluation of context engineering in AI-assisted software development. On the security side, the Week 1 prototype confirmed that `ChainPolicy` blocks 100% of multi-hop and *confused deputy* attacks where `PairwisePolicy` blocks only 60%, with 0% false blocks on baseline traffic. On the context-engineering side, controlled comparison using Claude Opus 5.5 Medium showed that when a minimal prompt already specifies exact interfaces and domain invariants, extended project context does not necessarily improve raw Test Pass Rate (both achieved **100% TPR, 0 defects, and 3.0 min TDT**). Nevertheless, extended context improved architectural consistency and defensive edge-case handling (empty-manifest rejection and explicit post-condition checks), justifying the integration of Experiment B.

**Directions for future work (PA2–PA5 and Master's thesis):**
- Extend the evaluation to multi-file refactoring tasks and larger test suites to avoid ceiling effects.
- Add Markov / sequence-model scoring and support for real OpenTelemetry exports from Google Online Boutique and DeathStarBench.
- Export narrowed and approved policies to Cilium / eBPF enforcement rules on a k3s cluster.

---

## References
1. Rose, S., Borchert, O., Mitchell, S., & Connelly, S. (2020). *Zero Trust Architecture*. NIST Special Publication 800-207. https://doi.org/10.6028/NIST.SP.800-207
2. Putra, R. R., et al. (2026). *eMicro: Real-Time Multi-Hop Access Control for Microservices with eBPF*. Proceedings of ACM CCS '26. https://doi.org/10.1145/3830454.3832688
3. Li, X., et al. (2021). *AutoArmor: Automatic Policy Generation for Inter-Service Access Control of Microservices*. 30th USENIX Security Symposium, pp. 3971–3988.
4. Xu, S., et al. (2023). *Log2Policy: An Approach to Generate Fine-Grained Access Control Rules for Microservices from Scratch*. ACSAC '23, pp. 229–240. https://doi.org/10.1145/3627106.3627137
5. Taulli, T. (2024). *AI-Assisted Programming: Better Planning, Coding, Testing, and Deployment*. O'Reilly Media.
6. Mohan, G. (2022). *Full Stack Testing: A Practical Guide for Delivering High Quality Software*. O'Reilly Media.
