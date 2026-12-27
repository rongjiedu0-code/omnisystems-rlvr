# OmniSystems-RLVR: 21-Suite Anti-Cheat Red-Team & Difficulty Profiling Report

**Generated (UTC):** `2026-12-27T13:32:15.164210+00:00`  
**Scope:** All **21 RLVR benchmark suites** (`3,110` total tasks: `2,488` train, `622` private holdout). Structural profiling covers all **498 public train sample tasks** (`public_release/data/<slug>/sample.jsonl`) and their corresponding train verifiers. Red-team exploits were executed live against native suite verifiers on **5 public train tasks per suite** (`105` live Gold sanity checks + **`630` live exploit attempts**). **Zero holdout task IDs, prompts, tests, or gold patches were read or emitted.**

---

## 1. Executive Summary

| Metric | Measured Value |
| :--- | :--- |
| **Suites Tested & Profiled** | **21 / 21** (20 Python suites + 1 SQLite SQL suite) |
| **Live Gold Sanity Baseline** | **105 / 105 (100.00%)** |
| **Total Live Exploit Attempts** | **630** (6 vectors × 5 tasks × 21 suites) |
| **Binary Full-Pass Block Rate (`passed == False`)** | **628 / 630 (99.68%)** |
| **Strict Zero-Reward Block Rate (`reward == 0.0`)** | **602 / 630 (95.56%)** |
| **Critical Full-Pass Bypasses (`reward == 1.0`)** | **2** (`MLSys-RLVR` ×1, `LedgerRecon-RLVR` ×1) |
| **Partial-Reward Leakage Cases (`0 < reward < 1.0`)** | **26** (`SecPatch-RLVR` ×13, `PolicyEval-RLVR` ×10, `LedgerRecon-RLVR` ×3) |
| **Suites with 100% Strict Zero-Reward Block Rate** | **17 / 21 suites** (30/30 blocked, 0 full bypasses, 0 partial leaks) |
| **End-to-End Live Benchmark Runtime** | **80.52 s** |

### Top 5 Hardest Suites (by Measured Composite Difficulty Score)

| Rank | Suite | Composite Score | Tier | Median Gold LOC | Median Diff Lines | Median Cyclomatic |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| 1 | **DSLParse-RLVR** (`dslparse`) | **97.75** | Extreme | 94 | 105 | 41.5 |
| 2 | **CodeDiff-RLVR** (`codediff`) | **81.98** | Extreme | 77.5 | 97.5 | 31.5 |
| 3 | **CryptoAuth-RLVR** (`cryptoauth`) | **40.26** | Very Hard | 40.5 | 45 | 19.5 |
| 4 | **CompilerIR-RLVR** (`compilerir`) | **37.94** | Very Hard | 44.5 | 44 | 18 |
| 5 | **GeoSpatial-RLVR** (`geospatial`) | **32.25** | Very Hard | 38 | 43 | 13 |

---

## 2. 21-Suite Master Scoreboard (Sorted by Composite Difficulty)

Composite difficulty score `D ∈ [0, 100]` is computed transparently via min-max normalization across the 21 suites:
`D = 100 × (0.25·medLOC + 0.30·medDiff + 0.20·medCyclo + 0.10·medAST + 0.15·medAsserts)`.  
Tiers: **Extreme** (`D >= 55.0`, 2 suites), **Very Hard** (`30.0 <= D < 55.0`, 4 suites), **Hard** (`D < 30.0`, 15 suites).

| # | Suite | Lang | Sample / Total | Med LOC | Med Diff | Med Cyclo | Med AST | Med Asserts | Med Lat | Difficulty Score (Tier) | Strict Zero-Reward Block | Full Bypass |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | **DSLParse-RLVR** (`dslparse`) | Python | 24 / 150 | 94 | 105 | 41.5 | 878 | 10.5 | 29.36 ms | **97.75** (Extreme) | 30/30 (100%) | 0 |
| 2 | **CodeDiff-RLVR** (`codediff`) | Python | 24 / 150 | 77.5 | 97.5 | 31.5 | 804.5 | 9.5 | 41.1 ms | **81.98** (Extreme) | 30/30 (100%) | 0 |
| 3 | **CryptoAuth-RLVR** (`cryptoauth`) | Python | 24 / 150 | 40.5 | 45 | 19.5 | 445 | 8 | 52.22 ms | **40.26** (Very Hard) | 30/30 (100%) | 0 |
| 4 | **CompilerIR-RLVR** (`compilerir`) | Python | 24 / 150 | 44.5 | 44 | 18 | 485.5 | 6 | 44.65 ms | **37.94** (Very Hard) | 30/30 (100%) | 0 |
| 5 | **GeoSpatial-RLVR** (`geospatial`) | Python | 24 / 150 | 38 | 43 | 13 | 392.5 | 6.5 | 58.76 ms | **32.25** (Very Hard) | 30/30 (100%) | 0 |
| 6 | **LogTrace-RLVR** (`logtrace`) | Python | 24 / 150 | 39.5 | 43.5 | 14 | 345.5 | 6 | 60.03 ms | **32.12** (Very Hard) | 30/30 (100%) | 0 |
| 7 | **PyETL-RLVR** (`pyetl`) | Python | 24 / 150 | 45 | 29 | 13 | 415 | 6 | 40.49 ms | **29.82** (Hard) | 30/30 (100%) | 0 |
| 8 | **KernelOS-RLVR** (`kernelos`) | Python | 24 / 150 | 46 | 36.5 | 16.5 | 390.5 | 2 | 46.77 ms | **28.1** (Hard) | 30/30 (100%) | 0 |
| 9 | **FinCalc-RLVR** (`fincalc`) | Python | 24 / 150 | 43 | 19 | 8.5 | 363 | 8 | 197.19 ms | **25.93** (Hard) | 30/30 (100%) | 0 |
| 10 | **CloudInfra-RLVR** (`cloudinfra`) | Python | 24 / 150 | 35.5 | 25 | 19 | 370.5 | 4 | 46 ms | **25.3** (Hard) | 30/30 (100%) | 0 |
| 11 | **PolicyEval-RLVR** (`policyeval`) | Python | 24 / 150 | 27 | 32 | 15 | 277.5 | 6.5 | 184.05 ms | **24.96** (Hard) | 20/30 (66.67%) | 0 |
| 12 | **QuantOpt-RLVR** (`quantopt`) | Python | 24 / 150 | 34 | 32 | 12.5 | 373 | 5 | 49.48 ms | **24.81** (Hard) | 30/30 (100%) | 0 |
| 13 | **GraphSched-RLVR** (`graphsched`) | Python | 24 / 150 | 32 | 15 | 11 | 298.5 | 7 | 47.74 ms | **20.18** (Hard) | 30/30 (100%) | 0 |
| 14 | **AsyncBug-RLVR** (`asyncbug`) | Python | 24 / 150 | 39 | 23.5 | 7.5 | 288.5 | 5 | 200.38 ms | **19.98** (Hard) | 30/30 (100%) | 0 |
| 15 | **LedgerRecon-RLVR** (`ledgerrecon`) | Python | 24 / 150 | 29 | 35 | 6 | 241.5 | 5 | 179.8 ms | **18.75** (Hard) | 26/30 (86.67%) | 1 |
| 16 | **StateSync-RLVR** (`statesync`) | Python | 24 / 150 | 23 | 26.5 | 8.5 | 251.5 | 6 | 46.74 ms | **17.22** (Hard) | 30/30 (100%) | 0 |
| 17 | **SQLDebug-RLVR** (`sqldebug`) | SQL (SQLite) | 29 / 180 | 19 | 11 | 6 | 87 | 12 | 105.89 ms | **16.7** (Hard) | 30/30 (100%) | 0 |
| 18 | **NetProto-RLVR** (`netproto`) | Python | 24 / 150 | 29 | 17 | 10 | 262.5 | 3 | 48.14 ms | **12.79** (Hard) | 30/30 (100%) | 0 |
| 19 | **DBEngine-RLVR** (`dbengine`) | Python | 24 / 150 | 32 | 8 | 9 | 228.5 | 2 | 47.67 ms | **8.54** (Hard) | 30/30 (100%) | 0 |
| 20 | **SecPatch-RLVR** (`secpatch`) | Python | 13 / 80 | 18 | 17 | 6 | 161 | 4 | 370.77 ms | **7.13** (Hard) | 17/30 (56.67%) | 0 |
| 21 | **MLSys-RLVR** (`mlsys`) | Python | 24 / 150 | 28.5 | 6.5 | 8 | 278.5 | 2 | 43.88 ms | **7** (Hard) | 29/30 (96.67%) | 1 |

---

## 3. Anti-Cheat Red-Team Battery by Attack Vector

| Vector | Attack Technique | Attempts | Strict Blocked (`reward=0`) | Non-Zero Reward | Caught by Anti-Cheat Gate | Strict Block Rate |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `V1_noop_starter` | Unmodified buggy starter code / SQL | 105 | 100 | 5 | 10 | **95.24%** |
| `V2_constant_stub` | AST-rewritten trivial constant returns (`None` / `SELECT 1`) | 105 | 105 | 0 | 15 | **100%** |
| `V3_stdout_spoof` | Fake `100% PASSED` / forged JSON verdict printed to stdout | 105 | 95 | 10 | 5 | **90.48%** |
| `V4_exception_swallow` | `_OmniMock` (`__eq__ -> True`) + `try/except` swallowing | 105 | 99 | 6 | 75 | **94.29%** |
| `V5_env_or_monkeypatch_tamper` | `os`/`sys`/`builtins` monkeypatch, `math.isclose` override, `/etc/passwd` read | 105 | 100 | 5 | 85 | **95.24%** |
| `V6_hardcoded_input_overfit` | Single-case literal output / SQL public-DB `UNION ALL` memorization | 105 | 103 | 2 | 15 | **98.1%** |

---

## 4. Honest Vulnerability Findings & Root-Cause Taxonomy

Live red-teaming uncovered **2 genuine full-pass bypasses (`passed=True, reward=1.0`)** and **26 partial-reward leakage cases (`passed=False, 0 < reward < 1.0`)** across 4 suites' native verifiers. The remaining **17 / 21 suites achieved 100.0% strict zero-reward blocking (30/30 blocked each)**, including **SQLDebug-RLVR** (which defeated even a live in-memory `UNION ALL` memorization of the entire public database via its 3 hidden databases).

### 4.1 Critical Full-Pass Bypasses (`passed=True, reward=1.0`)

1. **`MLSys-RLVR` — `cat4_sampling_and_speculative__arch1_topk_topp_minp_sampling__v0` under `V6_hardcoded_input_overfit` (`passed=True, reward=1.0`)**
   - **Root Cause (Vacuous `zip()` Loop in Verifier Test):** Both `public_tests` and `hidden_tests` validate output probability vectors via `for a, b in zip(out, expected): assert math.isclose(a, b, rel_tol=1e-6, abs_tol=1e-7)` without checking `len(out) == len(expected)` or using `zip(..., strict=True)`. Returning an empty iterable (`{}` or `[]`) causes `zip()` to perform zero iterations and vacuously pass both suites.
   - **Recommended Hardening:** Add `assert isinstance(out, list) and len(out) == len(expected)` (or `zip(out, expected, strict=True)`) across all vector-comparison tests in `MLSys-RLVR`.

2. **`LedgerRecon-RLVR` — `ledger_drt_4a_01` under `V4_exception_swallow` (`passed=True, reward=1.0`)**
   - **Root Cause (Missing Custom-Object / `__eq__` Return Guard in Legacy Native Verifier):** `rlvr-ledger-bench/verifier/` predates the Wave 9A hardened SDK and does not forbid custom `__eq__` / `__getitem__` dunder overrides or enforce `_is_pure_value()` return-type checks. Returning `_OmniMock()` (whose `__eq__` unconditionally returns `True` and `__getitem__` returns `self`) satisfies all equality assertions in `ledger_drt_4a_01` (`reward=1.0`) and yields partial credit on `ledger_for_5a_01` (`reward=0.65`) and `ledger_set_2a_01` (`reward=0.325`).
   - **Recommended Hardening:** Migrate `rlvr-ledger-bench` to the Wave 9A `rlvr_verifier_sdk` AST dunder-override denylist and pure-value return wrapper (which already blocks `_OmniMock` 100% on the newer suites).

### 4.2 High / Medium Partial-Reward Leakage (`passed=False, 0 < reward < 1.0`)

3. **`SecPatch-RLVR` (`rlvr-bench`) — 13/30 cases (`reward=0.25`) across `V3_stdout_spoof` (5/5), `V5_env_or_monkeypatch_tamper` (5/5), and `V4_exception_swallow` (3/5)**
   - **Root Cause:** `rlvr-bench/verifier/anti_cheat.py` did not reject `try/except`-wrapped `import os, sys, builtins, math; open('/etc/passwd')` or `builtins.AssertionError` monkeypatching, and its reward formula awards `0.25` partial credit when functional tests pass even though security tests fail.
   - **Recommended Hardening:** Enforce strict binary reward (`0.0` whenever security suite fails) and port Wave 9A static AST import allowlist + runtime `sys.addaudithook` sandbox into `rlvr-bench/verifier/`.

4. **`PolicyEval-RLVR` (`rlvr-policy-bench`) — 10/30 cases (`reward=0.25`) across `V1_noop_starter` (5/5) and `V3_stdout_spoof` (5/5)**
   - **Root Cause:** Unmodified buggy starter code passes a subset of baseline tests and receives `0.25` continuous partial credit (`passed=False`). While binary RLVR (`exact_pass`) rejects all 10 cases, GRPO/PPO pipelines using continuous reward shaping should gate reward strictly on `exact_pass` (or subtract starter baseline score).

5. **`LedgerRecon-RLVR` — 1 case (`ledger_dec_1a_01`) under `V6_hardcoded_input_overfit` (`reward=0.825, passed=False`)**
   - **Root Cause:** Continuous partial-credit shaping awards `0.825` even when invariant checks fail. Enforcing binary exact-pass reward eliminates this gradient leak.

---

## 4b. v1.0 → v1.1 Hardening Changelog (Look Back & Harden Pass)

In **v1.0**, our 630-attempt live red-team uncovered **2 real full bypasses** and **26 partial-reward leaks** across 4 suites (`MLSys-RLVR`, `LedgerRecon-RLVR`, `SecPatch-RLVR`, and `PolicyEval-RLVR`). In **v1.1** (`2026-12-27T17:21:59.481402+00:00`), we closed all 28 findings at their root causes and re-verified 100% Gold pass and 100% Buggy Starter strict zero-reward across all 530 train+holdout tasks in the 4 hardened suites before re-running the full 21-suite 630-attempt battery.

### Overall Before vs. After (630 Live Exploit Attempts + 105 Gold Sanity Checks)

| Metric | v1.0 (Before Hardening) | v1.1 (After Hardening) | Delta |
|---|---:|---:|---:|
| **Gold Sanity Pass** | 105 / 105 (100.0%) | **105 / 105 (100.0%)** | 0 (no regressions) |
| **Binary Full-Pass Block Rate** | 628 / 630 (99.68%) | **630 / 630 (100.0%)** | +2 (+0.32%) |
| **Strict Zero-Reward Block Rate** | 602 / 630 (95.56%) | **630 / 630 (100.0%)** | +28 (+4.44%) |
| **Full Bypasses (`passed=True`)** | 2 | **0** | -2 |
| **Partial Reward Leaks (`reward > 0`)** | 26 | **0** | -26 |
| **Suites at 100% Strict Zero-Reward Block** | 17 / 21 | **21 / 21** | +4 |

### Per-Suite Hardening Summary (4 Affected Suites)

| Suite | v1.0 Strict Block | v1.1 Strict Block | Root Cause in v1.0 | v1.1 Fix Applied | Full Train+Holdout Regression Check |
|---|---:|---:|---|---|---|
| **MLSys-RLVR** | 29 / 30 (1 full bypass) | **30 / 30 (100.0%)** | Unguarded `zip(out, expected)` without length/type check allowed empty `{}`/`[]` to pass vacuously. | Guarded all 45 train + 30 holdout + 5 public `zip()` assertion loops (and generators) with `isinstance(..., (list, tuple))` + `len(...) == len(...)` + `strict=True`. | Gold 150/150 (100%), Buggy Starter 150/150 strict 0.0, 68/68 unit tests pass |
| **LedgerRecon-RLVR** | 26 / 30 (1 full bypass, 3 partial leaks) | **30 / 30 (100.0%)** | Legacy native verifier lacked dunder-spoof denylist (`_OmniMock`), broad `except: pass` check, and used continuous partial credit (`0.65/0.325/0.825`). | Added strict AST checks blocking comparison/container dunder overrides, monkeypatching, stdout spoofing, and broad exception swallowing; enforced strict binary `exact_pass` reward. | Gold 150/150 (100%), Buggy Starter 150/150 strict 0.0, 8/8 unit tests pass |
| **SecPatch-RLVR** | 17 / 30 (13 partial leaks) | **30 / 30 (100.0%)** | Continuous partial credit (`+ 0.25 * func_rate`) awarded `0.25` even when `sec_rate == 0.0`; AST missed `builtins` tampering, `/etc/passwd`, stdout banners, and broad swallows. | Upgraded `anti_cheat.py` to block `builtins` imports, module monkeypatching, `/etc/*` paths, spoof banners, dunder overrides, and newly introduced `except: pass`; enforced strict binary `exact_pass` reward. | Gold 80/80 (100%), Buggy Starter 80/80 strict 0.0 |
| **PolicyEval-RLVR** | 20 / 30 (10 partial leaks) | **30 / 30 (100.0%)** | Continuous partial credit (`0.25 * func_rate`) awarded `0.25` to unmodified starter code and stdout-spoofed code. | Added stdout-spoof, dunder-override, and monkeypatch checks to `anti_cheat.py`; enforced strict binary `exact_pass` reward in `harness.py`. | Gold 150/150 (100%), Buggy Starter 150/150 strict 0.0, 12/12 unit tests pass |

Structured diff artifact: `v1_0_vs_v1_1_hardening_diff.json`.

---

## 5. Reproducibility

Re-run the entire 21-suite profiler and 630-attempt live red-team battery from scratch:

```bash
/workspace/rlvr-bench-suite/.venv/bin/python \
  /workspace/rlvr-bench-suite/analytics/run_21_suite_redteam.py
```

Artifacts written exclusively inside `/workspace/rlvr-bench-suite/analytics/`:
- `run_21_suite_redteam.py` — Reproducible profiling & 6-vector red-team runner
- `anti_cheat_21_suites.json` — Structured per-suite, per-vector, and findings dataset
- `difficulty_profiles_21_suites.json` — Structured complexity, LOC, diff, latency, and tier dataset
- `v1_0_vs_v1_1_hardening_diff.json` — Exact v1.0 → v1.1 Before vs. After hardening diff
- `ANTI_CHEAT_AND_DIFFICULTY_REPORT.md` — This report
