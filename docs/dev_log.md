# Development Log — PathPolicy (PA1)

Two AI usage approaches selected for longitudinal comparison across PA1–PA5:
1. **Code Generation** — using AI to generate source code from specifications/context.
2. **Code Review** — using AI to inspect existing code for defects, edge cases, and style issues.

| # | Date | Task | Acceptance Criteria | AI Tool & Model | Approach | Context Provided | T_impl (min) | T_verif (min) | T_corr (min) | Defects Found | Engineering Decision & Verification |
|---|------|------|---------------------|-----------------|----------|------------------|--------------|---------------|--------------|---------------|-------------------------------------|
| 1 | 2026-12-19 | Build Week 1 initial prototype (`FR1–FR5`: `models.py`, `traces.py`, `policy.py`, `evaluate.py`, sample data, dev tests) | AC1–AC8, D1–D6 | Antigravity (Gemini) | Code Generation | Full requirements spec (FR1–FR5, AC1–AC8, D1–D6), project constraints | _(fill)_ | _(fill)_ | _(fill)_ | 1 (`RuntimeWarning` in `__init__.py` eager import of `evaluate`) | Removed eager import of `evaluate` from `__init__.py`; verified with `pytest -v` (12/12 passed) and CLI runs on `traces_v1.json` and `attacks.json`. |
| 2 | _(date)_ | Week 2 — Experiment A (`FR6`: `propose_update`, Minimal Context) | AC9–AC10 + 6 hidden eval tests | _(same model as Exp B)_ | Code Generation | Minimal context (`experiments/exp_a/prompt.md` only) | _(fill)_ | _(fill)_ | _(fill)_ | _(fill)_ | _(fill after running hidden eval tests)_ |
| 3 | _(date)_ | Week 2 — Experiment B (`FR6`: `propose_update`, Extended Context) | AC9–AC10 + 6 hidden eval tests | _(same model as Exp A)_ | Code Generation | Extended context (`experiments/exp_b/prompt.md`: task + source code + manifests + dev tests) | _(fill)_ | _(fill)_ | _(fill)_ | _(fill)_ | _(fill after running hidden eval tests)_ |
| 4 | _(date)_ | Final integration & Code Review of chosen `updater.py` | AC1–AC10 + all dev & eval tests | _(model)_ | Code Review | Integrated `pathpolicy/` package | _(fill)_ | _(fill)_ | _(fill)_ | _(fill)_ | _(fill)_ |
