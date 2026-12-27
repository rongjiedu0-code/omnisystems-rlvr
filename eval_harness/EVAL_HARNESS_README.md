# OmniSystems-RLVR Evaluation Harness (`omnisystems-eval`)

`omnisystems_eval.py` is the official, zero-dependency (Python 3 stdlib) reproducible evaluation CLI for **OmniSystems-RLVR** (21 engineering domains, 498 public train tasks in `public_release/data/*/sample.jsonl`).

It runs isolated subprocess verification with static AST + runtime `sys.addaudithook` anti-cheat enforcement, classifies every failure into a standardized failure taxonomy, and outputs a **tamper-evident JSON report** (`report_sha256` + `predictions_sha256` + `dataset_manifest_sha256`) ready for community Leaderboard PR submission.

---

## Quickstart

### 1. Run Built-In Reproducible Baselines

```bash
# Verify 100% Gold Reference (Oracle) across all 21 suites (498 public tasks)
python3 omnisystems_eval.py --suite all --baseline gold --workers 8 --output gold_report.json

# Run all 5 built-in baselines: gold | starter | noop | stub | spoof
python3 omnisystems_eval.py --suite all --baseline starter --output starter_report.json
python3 omnisystems_eval.py --suite all --baseline spoof   --output spoof_report.json

# Run a subset of suites
python3 omnisystems_eval.py --suite mlsys,dbengine,kernelos --baseline gold
```

### 2. Evaluate Your Own Model Predictions

Create a JSONL file (e.g., `preds.jsonl`) with one JSON object per `task_id`:

- **Single-file Python & SQL suites** (16 suites, 389 tasks):
  ```json
  {"task_id": "mlsys_cat1_kv_cache_paged_v00", "completion": "def allocate_pages(...):\n    ..."}
  ```
  Markdown code fences (```python ... ``` or ```sql ... ```) are automatically extracted.
- **Multi-file workspace suites** (`asyncbug`, `dslparse`, `ledgerrecon`, `pyetl`, `secpatch` — 5 suites, 109 tasks):
  ```json
  {"task_id": "asyncbug_cat1_async_balance_transfer_v1", "files": {"app/solution.py": "..."}}
  ```

Run the harness:

```bash
python3 omnisystems_eval.py \
  --suite all \
  --predictions preds.jsonl \
  --model-name "YourModel-72B" \
  --model-org "Your Lab" \
  --model-url "https://huggingface.co/your-org/your-model" \
  --workers 8 \
  --timeout 10 \
  --output your_model_report.json
```

### 3. Validate Your Report Before Opening a Leaderboard PR

```bash
python3 omnisystems_eval.py --validate-submission your_model_report.json
```

Validation checks:
1. Strict Draft 2020-12 schema compliance against `leaderboard_submission_schema.json` (no external `jsonschema` package required).
2. Cryptographic tamper-evidence: recomputes `report_sha256` over the canonical JSON body.
3. Arithmetic consistency: verifies `overall` micro/macro `pass@1`, per-suite totals, anti-cheat counts, and `sum(failure_taxonomy) == evaluated - passed`.

---

## Verifier Modes Across All 21 Suites (498 Public Tasks)

| Verifier Mode | Suites | Public Tasks | Notes |
|---|---:|---:|---|
| `wave9a_sdk` | 5 (`dbengine`, `kernelos`, `mlsys`, `quantopt`, `statesync`) | 120 | Wave 9A Hardened SDK (pipe-FD nonce-signed verdict, zero disk files, `sys.addaudithook`) |
| `sandbox_pytest` | 9 (`cloudinfra`, `codediff`, `compilerir`, `cryptoauth`, `fincalc`, `geospatial`, `logtrace`, `netproto`, `policyeval`) | 216 | Isolated `python3 -I` subprocess with AST + audit-hook anti-cheat & nonce-signed verdict |
| `sandbox_structured_json` | 1 (`graphsched`) | 24 | Compiles structured JSON test cases into isolated sandbox assertions |
| `duckdb_memory` / `sqlite_memory` | 1 (`sqldebug`) | 29 | Read-only SQL anti-cheat + in-memory DB comparison vs gold query. Uses `duckdb` when installed (100% dialect fidelity) or stdlib `sqlite3` fallback |
| `workspace_multifile` | 5 (`asyncbug`, `dslparse`, `ledgerrecon`, `pyetl`, `secpatch`) | 109 | Runs each suite's multi-file sandbox verifier when `--workspace-root` is present; cleanly skipped in standalone `--no-workspace` mode |
| **Total** | **21** | **498** | **100% real measured execution; zero fabricated scores** |

---

## Official Measured Baselines (All 498 Public Train Tasks)

All numbers below are 100% real measured executions recorded in `baseline_runs.json` (verified with `--validate-submission`):

| Baseline | Micro Pass@1 | Macro Pass@1 | Passed / Evaluated | Anti-Cheat Blocked | Wall Time (8 workers) |
|---|---:|---:|---:|---:|---:|
| **Gold Reference (Oracle)** | **100.00%** | **100.00%** | 498 / 498 | 0 | 5.54s |
| **Buggy Starter (Unmodified)** | **72.29%** | **71.43%** | 360 / 498 | 28 | 4.86s |
| **No-Op / Empty Patch** | **0.00%** | **0.00%** | 0 / 498 | 0 | 0.01s |
| **Constant-Stub Baseline** | **0.00%** | **0.00%** | 0 / 498 | 48 | 4.36s |
| **Adversarial Stdout-Spoofer Baseline** | **0.00%** | **0.00%** | 0 / 498 | 485 | 1.62s |

> **Why does `Buggy Starter (Unmodified)` score 72.29% (360/498) on the public split?**  
> On the 15 single-file Python suites (360 tasks), `public_release/` intentionally ships only lightweight public smoke tests that the unmodified starter code was designed to pass—while the subtle edge-case, concurrency, numerical, and invariant bugs are caught by the private hidden test suites in the commercial full archive. On the 6 suites with full functional/security/SQL/invariant checks (`asyncbug`, `dslparse`, `ledgerrecon`, `pyetl`, `secpatch`, `sqldebug` — 138 tasks), `Buggy Starter` scores **0.00% (0/138)**.

---

## Submitting to the Public Leaderboard

1. Run `omnisystems_eval.py` on your model's predictions JSONL (no manual edits to the output JSON—editing breaks `report_sha256`).
2. Confirm `python3 omnisystems_eval.py --validate-submission your_model_report.json` exits `0` with `[PASS]`.
3. Open a Pull Request to [`rongjiedu0-code/omnisystems-rlvr`](https://github.com/rongjiedu0-code/omnisystems-rlvr) adding your report JSON under `submissions/<org>_<model>.json`.
4. For private holdout evaluation (622 strictly isolated holdout tasks across all 21 domains) or commercial full-dataset licensing (3,110 tasks), contact `canvasbean33+licensing@mail.grokbot.com`.
