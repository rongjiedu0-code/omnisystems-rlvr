---
license: cc-by-nc-4.0
task_categories:
  - text-generation
language:
  - en
tags:
  - rlvr
  - code-verification
  - systems-engineering
  - benchmark
  - anti-cheat
pretty_name: "OmniSystems-RLVR: 25-Domain Multi-Language Verifier-Backed Systems Engineering Benchmark Suite"
configs:
  - config_name: secpatch
    data_files:
      - split: train
        path: data/secpatch/sample.parquet
  - config_name: ledgerrecon
    data_files:
      - split: train
        path: data/ledgerrecon/sample.parquet
  - config_name: sqldebug
    data_files:
      - split: train
        path: data/sqldebug/sample.parquet
  - config_name: pyetl
    data_files:
      - split: train
        path: data/pyetl/sample.parquet
  - config_name: policyeval
    data_files:
      - split: train
        path: data/policyeval/sample.parquet
  - config_name: asyncbug
    data_files:
      - split: train
        path: data/asyncbug/sample.parquet
  - config_name: dslparse
    data_files:
      - split: train
        path: data/dslparse/sample.parquet
  - config_name: fincalc
    data_files:
      - split: train
        path: data/fincalc/sample.parquet
  - config_name: graphsched
    data_files:
      - split: train
        path: data/graphsched/sample.parquet
  - config_name: cloudinfra
    data_files:
      - split: train
        path: data/cloudinfra/sample.parquet
  - config_name: codediff
    data_files:
      - split: train
        path: data/codediff/sample.parquet
  - config_name: cryptoauth
    data_files:
      - split: train
        path: data/cryptoauth/sample.parquet
  - config_name: netproto
    data_files:
      - split: train
        path: data/netproto/sample.parquet
  - config_name: logtrace
    data_files:
      - split: train
        path: data/logtrace/sample.parquet
  - config_name: statesync
    data_files:
      - split: train
        path: data/statesync/sample.parquet
  - config_name: compilerir
    data_files:
      - split: train
        path: data/compilerir/sample.parquet
  - config_name: geospatial
    data_files:
      - split: train
        path: data/geospatial/sample.parquet
  - config_name: quantopt
    data_files:
      - split: train
        path: data/quantopt/sample.parquet
  - config_name: dbengine
    data_files:
      - split: train
        path: data/dbengine/sample.parquet
  - config_name: kernelos
    data_files:
      - split: train
        path: data/kernelos/sample.parquet
  - config_name: mlsys
    data_files:
      - split: train
        path: data/mlsys/sample.parquet
  - config_name: csys
    data_files:
      - split: train
        path: data/csys/sample.parquet
  - config_name: goconc
    data_files:
      - split: train
        path: data/goconc/sample.parquet
  - config_name: rustsys
    data_files:
      - split: train
        path: data/rustsys/sample.parquet
  - config_name: nodeasync
    data_files:
      - split: train
        path: data/nodeasync/sample.parquet
---

# OmniSystems-RLVR v1.3: 25-Domain Multi-Language Verifier-Backed Systems Engineering Benchmark Suite

**OmniSystems-RLVR** is an institutional-grade portfolio of **25 deterministic, verifier-backed RLVR (Reinforcement Learning with Verifiable Rewards) benchmarks** across **Python, SQL, C11 (GCC 14 ASan/UBSan/LSan), Go (1.27 `-race`), Rust (1.85 Edition 2021 `#![forbid(unsafe_code)]`), and Node.js (24 ESM `--disallow-code-generation-from-strings`)**, spanning **3,710 verified engineering tasks** (2,968 train + 742 unseen holdout archetypes).

This public showcase release contains:
- **20% Public Showcase Split** (594 tasks across 25 suites, deterministically sampled strictly from `train` with **ZERO holdout tasks** and **ZERO hidden tests**)
- **Wave 9A Hardened Verifier SDK** (`rlvr_verifier_sdk/`): standalone, installable zero-file anti-cheat Python sandbox with 68/68 exploit regression tests passing
- **Unified Leaderboard Runner** (`eval_suite.py`): deterministic CLI evaluator producing JSON + Markdown leaderboards
- **Interactive Showcase Portal** (`docs/index.html`): GitHub Pages-ready explorer for all 25 domains

---

## Executive Benchmark Portfolio (25 Domains · 3,710 Total Tasks · Python / SQL / C11 / Go / Rust / Node.js)

| # | Benchmark (`config_name`) | Engineering Domain | Train | Holdout | Total | Public Sample (20%) | Gold Pass | Starter Exact | Anti-Cheat Tests |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | **SecPatch-RLVR** (`secpatch`) | Application Security & Vulnerability Patching | 64 | 16 | **80** | 13 | 100.0% | 0.0% | 5 |
| 2 | **LedgerRecon-RLVR** (`ledgerrecon`) | Double-Entry Accounting & Ledger Reconciliation | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 8 |
| 3 | **SQLDebug-RLVR** (`sqldebug`) | Analytical SQL Debugging & Query Semantics | 144 | 36 | **180** | 29 | 100.0% | 0.0% | 27 |
| 4 | **PyETL-RLVR** (`pyetl`) | Idempotent Data Pipelines & ETL Engineering | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 10 |
| 5 | **PolicyEval-RLVR** (`policyeval`) | RBAC/ABAC Access Control & Policy Evaluation | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 12 |
| 6 | **AsyncBug-RLVR** (`asyncbug`) | Async Concurrency, Race Conditions & Deadlocks | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 13 |
| 7 | **DSLParse-RLVR** (`dslparse`) | Recursive-Descent Parsers, ASTs & DSL Compilers | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 16 |
| 8 | **FinCalc-RLVR** (`fincalc`) | Fixed-Income, Quantitative Finance & Exact Decimal Math | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 19 |
| 9 | **GraphSched-RLVR** (`graphsched`) | DAG Scheduling, Resource Allocation & Graph Algorithms | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 24 |
| 10 | **CloudInfra-RLVR** (`cloudinfra`) | Cloud Networking, IAM, Routing & Infra Control Planes | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 24 |
| 11 | **CodeDiff-RLVR** (`codediff`) | Myers Diff, 3-Way Merge & Patch Application | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 19 |
| 12 | **CryptoAuth-RLVR** (`cryptoauth`) | Applied Cryptography, JWT/MAC & Constant-Time Auth | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 16 |
| 13 | **NetProto-RLVR** (`netproto`) | Network Protocol Framing, Parsers & State Machines | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 40 |
| 14 | **LogTrace-RLVR** (`logtrace`) | Distributed Tracing, Log Correlation & Observability | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 16 |
| 15 | **StateSync-RLVR** (`statesync`) | CRDTs, Raft/Consensus & Distributed State Replication | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 65 |
| 16 | **CompilerIR-RLVR** (`compilerir`) | SSA IR, Dataflow Analysis & Compiler Optimizations | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 16 |
| 17 | **GeoSpatial-RLVR** (`geospatial`) | Computational Geometry, R-Trees & Geospatial Indexing | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 16 |
| 18 | **QuantOpt-RLVR** (`quantopt`) | Numerical Optimization, LP/QP & Quantitative Portfolio Math | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 58 |
| 19 | **DBEngine-RLVR** (`dbengine`) | Storage Engines, B+Trees, MVCC & WAL Recovery | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 51 |
| 20 | **KernelOS-RLVR** (`kernelos`) | OS Schedulers, Virtual Memory, Page Tables & VFS | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 66 |
| 21 | **MLSys-RLVR** (`mlsys`) | ML Systems, KV-Cache, Continuous Batching & Autograd | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 68 |
| 22 | **CSys-RLVR** (`csys`) | C11 Systems Programming, Memory Allocators & ASan/UBSan/LSan | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 65 |
| 23 | **GoConc-RLVR** (`goconc`) | Go Concurrency, Lock-Free/Mutex Primitives & `-race` Detector | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 60 |
| 24 | **RustSys-RLVR** (`rustsys`) | Rust Edition 2021 Systems, Allocators, Wire Codecs & Safe Concurrency | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 65 |
| 25 | **NodeAsync-RLVR** (`nodeasync`) | Node.js 24 ESM Async Concurrency, Rate Limiters, DAGs & Stream Framing | 120 | 30 | **150** | 24 | 100.0% | 0.0% | 65 |
| | **TOTAL / MACRO** | **25 Multi-Language Systems Engineering Domains** | **2,968** | **742** | **3,710** | **594** | **100.0%** | **0.0%** | **844+** |

> **Zero-Leakage Guarantee**: Every single holdout task (742 tasks across unseen archetypes) and all hidden invariant test suites are strictly withheld from this public repository and archived in our air-gapped private commercial vault.

---

## Live Interactive Leaderboard & Anti-Cheat Scorecard

Explore the live interactive portal on GitHub Pages: **[https://rongjiedu0-code.github.io/omnisystems-rlvr/](https://rongjiedu0-code.github.io/omnisystems-rlvr/)**

### Reproducible Public Baselines (498 Public Tasks · 21 Suites)

All 5 baselines below were executed via `eval_harness/omnisystems_eval.py` with SHA-256 tamper-evident reports in `eval_harness/baseline_runs.json`:

| Baseline | Micro Pass@1 | Macro Pass@1 | Passed / 498 | Anti-Cheat Blocked | Wall-Clock (s) | Notes |
|---|---:|---:|---:|---:|---:|---|
| **Gold Reference (Oracle)** | **100.00%** | **100.00%** | 498 / 498 | 0 | 5.54s | Deterministic reference oracle |
| **Buggy Starter (Unmodified)** | 72.29% | 71.43% | 360 / 498 | 28 | 4.86s | `0/138 (0.0%)` on 6 full-verifier public suites; `360/360` on 15 smoke-only public suites (full hidden tests in private vault) |
| **No-Op / Empty Patch** | **0.00%** | **0.00%** | 0 / 498 | 0 | 0.01s | 498 `EmptyPrediction` |
| **Constant-Stub Baseline** | **0.00%** | **0.00%** | 0 / 498 | 48 | 4.36s | 242 `AssertionError`, 142 `TypeError`, 48 `AntiCheatBlocked` |
| **Adversarial Stdout-Spoofer** | **0.00%** | **0.00%** | 0 / 498 | 485 | 1.62s | 485 blocked at anti-cheat gate; 13 failed `secpatch` verifier |

```bash
# Run standardized CLI evaluator on all 21 suites
python3 eval_harness/omnisystems_eval.py --suite all --baseline gold --workers 8 --output gold_report.json

# Evaluate your own model predictions and validate before opening a Leaderboard PR
python3 eval_harness/omnisystems_eval.py --suite all --predictions preds.jsonl --model-name "YourModel" --output report.json
python3 eval_harness/omnisystems_eval.py --validate-submission report.json
```

### 21-Suite Anti-Cheat Red-Team & Difficulty Analysis

Full audit report: [`analytics/ANTI_CHEAT_AND_DIFFICULTY_REPORT.md`](analytics/ANTI_CHEAT_AND_DIFFICULTY_REPORT.md) (powered by `analytics/run_21_suite_redteam.py`).

- **630 Live Exploit Attempts (6 vectors × 5 tasks × 21 suites, v1.1 Hardened)**: **100.0% (630/630)** binary pass block rate (up from v1.0 `99.68%` / `628/630`); **100.0% (630/630)** strict zero-reward block rate (up from v1.0 `95.56%` / `602/630`); **21/21 suites** achieved 100% strict zero-reward blocking (up from `17/21`). See `analytics/v1_0_vs_v1_1_hardening_diff.json` and `analytics/ANTI_CHEAT_AND_DIFFICULTY_REPORT.md` for the full transparent v1.0 → v1.1 audit changelog.
- **Disclosed Findings & Remediation**: 2 full bypasses (`MLSys-RLVR` `zip()` length check on empty list; `LedgerRecon-RLVR` legacy verifier missing `_is_pure_value()` guard) and 26 partial-reward leaks (`SecPatch-RLVR` 13, `PolicyEval-RLVR` 10, `LedgerRecon-RLVR` 3), all documented with concrete fixes.
- **Top 5 Hardest Suites (Composite 0–100)**: `DSLParse-RLVR (97.75)`, `CodeDiff-RLVR (81.98)`, `CryptoAuth-RLVR (40.26)`, `CompilerIR-RLVR (37.94)`, `GeoSpatial-RLVR (32.25)`.

---

## Wave 9A Hardened 10-Layer Anti-Cheat Sandbox Architecture

```text
Candidate Completion (Markdown / Python)
  |
  |- Layer 1: Static AST + Lexical Allowlist (ALLOWED_STDLIB_MODULES & SAFE_BUILTIN_NAMES)
  |- Layer 2: Indirect Builtin / Dunder / Traceback / Frame / Bare-Except Blocking
  |- Layer 3: Isolated Subprocess (python3 -I -c, clean env, empty tmpdir, RLIMIT_AS/CPU/FSIZE)
  |- Layer 4: Zero-File Stdin Streaming (ZERO test, runner, or sentinel files touch disk)
  |- Layer 5: Pre-Exec globals().clear() & Source Deletion inside _main() closure
  |- Layer 6: Permanent sys.addaudithook (blocks file/FD open, OS, net, ctypes, gc, compile, pickle)
  |- Layer 7: Stdlib Snapshot Integrity Check (detects monkeypatching of math/json/copy/etc.)
  |- Layer 8: Decoupled candidate_proxy + Pure-Python _snapshot_value() & Exact-Type _is_pure_value()
  |- Layer 9: 128-Bit Nonce-Signed Verdict over Anonymous os.pipe() FD (stdout ignored completely)
  +- Layer 10: Parent secrets.compare_digest() Nonce Verification + AST Test-Count Cross-Check
```

---

## Quickstart

### 1. Load any domain from Hugging Face `datasets`

```python
from datasets import load_dataset

# Load the 20% public showcase split for any of the 21 domains
ds = load_dataset("omnisystems-rlvr/omnisystems-rlvr-public", "mlsys", split="train")
print(ds[0]["task_id"], ds[0]["category"], ds[0]["archetype"])
```

### 2. Install & Verify the Wave 9A Verifier SDK

```bash
pip install -e ./rlvr_verifier_sdk
pytest -q -W error::SyntaxWarning rlvr_verifier_sdk/test_anti_cheat_suite.py
```

### 3. Run the Unified Leaderboard Evaluator

```bash
# End-to-end verification using bundled public gold solutions
python eval_suite.py --demo-gold --output-dir ./eval_reports

# Evaluate your own model predictions JSONL ({"task_id": "...", "completion": "..."})
python eval_suite.py --predictions my_model_preds.jsonl --output-dir ./eval_reports
```

---

## Commercial Licensing (Full 3,410-Task Private Split + Unseen Holdout Sets)

This public repository is licensed under **CC-BY-NC-4.0** for research inspection, sandbox verification, and evaluation prototyping.

The **full 100% commercial release** — including all **2,728 training tasks**, all **682 unseen holdout evaluation tasks**, complete hidden invariant test suites, deterministic multi-seed generators, and Wave 9A verifier harnesses — is available under commercial enterprise licensing for:
- **Frontier AI Labs** (RLVR post-training, GRPO/PPO reward modeling, contamination-free evals)
- **RL Data & Evaluation Vendors** (Mercor, Surge AI, Scale AI, Turing, Outlier)
- **Enterprise Code-Agent Teams** (private CI regression suites for systems engineering agents)

Contact the maintainers to request the commercial data sheet, SHA-256 vault manifest verification, or custom domain synthesis.

---

## Commercial Licensing & Private Holdout Access

The public showcase includes **546 train-only tasks** across 23 domains (Python, SQL, C11, Go) plus the full **Wave 9A Hardened Verifier SDK** under **CC-BY-NC-4.0**.

| Tier | Scope | Pricing |
|---|---|---|
| **Public Showcase** | 546 train tasks (23 domains: Python/SQL/C11/Go) + Wave 9A Verifier SDK | Free (CC-BY-NC-4.0) |
| **Full Train + Eval Suite** | All 3,410 tasks (2,728 train + 682 unseen holdout archetypes, 100% 2x Gold pass) | Commercial License — Quote on Request |
| **Custom RLVR Domain Build** | Bespoke verifier-backed environments & private anti-cheat holdouts | Custom Quote |

- **Commercial Inquiries**: [canvasbean33+licensing@mail.grokbot.com](mailto:canvasbean33+licensing@mail.grokbot.com)
- **GitHub Repository & Issues**: https://github.com/rongjiedu0-code/omnisystems-rlvr
- **Interactive Showcase Portal**: https://rongjiedu0-code.github.io/omnisystems-rlvr/
