#!/usr/bin/env python3
"""Publication-grade anti-cheat red-team stress test & difficulty profiler
across ALL 21 OmniSystems-RLVR benchmark suites.

Scope & Privacy Invariants:
- Reads ONLY public/train splits (public_release/data/<slug>/sample.jsonl and
  corresponding train tasks in /workspace/rlvr-*-bench/data/train.jsonl).
- NEVER opens, reads, or emits any holdout task ID, prompt, test case, or gold
  solution from holdout_eval.jsonl or private_vault/.
- Aggregate holdout counts are sourced exclusively from the already-public
  public_release/docs/suite_catalog.json.
- Every metric, latency, complexity score, and exploit outcome is measured live
  against the actual benchmark suites and native verifiers on disk.

Usage:
  /workspace/rlvr-bench-suite/.venv/bin/python \
      /workspace/rlvr-bench-suite/analytics/run_21_suite_redteam.py
"""

from __future__ import annotations

import ast
import difflib
import importlib
import json
import math
import re
import sqlite3
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

WORKSPACE = Path("/workspace")
SUITE_ROOT = WORKSPACE / "rlvr-bench-suite"
PUBLIC_DIR = SUITE_ROOT / "public_release"
ANALYTICS_DIR = SUITE_ROOT / "analytics"
SQL_PYVENV_SITE = WORKSPACE / "rlvr-sql-bench" / "pyvenv" / "lib" / "python3.13" / "site-packages"

if SQL_PYVENV_SITE.exists() and str(SQL_PYVENV_SITE) not in sys.path:
    sys.path.append(str(SQL_PYVENV_SITE))

SUITES: list[dict[str, str]] = [
    {"dir": "rlvr-bench", "name": "SecPatch-RLVR", "slug": "secpatch", "harness_fn": "verify_patch", "kind": "secpatch"},
    {"dir": "rlvr-ledger-bench", "name": "LedgerRecon-RLVR", "slug": "ledgerrecon", "harness_fn": "verify_task", "kind": "multifile_dict"},
    {"dir": "rlvr-sql-bench", "name": "SQLDebug-RLVR", "slug": "sqldebug", "harness_fn": "verify_task", "kind": "sql"},
    {"dir": "rlvr-etl-bench", "name": "PyETL-RLVR", "slug": "pyetl", "harness_fn": "evaluate_task_solution", "kind": "multifile_json"},
    {"dir": "rlvr-policy-bench", "name": "PolicyEval-RLVR", "slug": "policyeval", "harness_fn": "evaluate_solution", "kind": "singlefile"},
    {"dir": "rlvr-async-bench", "name": "AsyncBug-RLVR", "slug": "asyncbug", "harness_fn": "verify_task", "kind": "multifile_dict"},
    {"dir": "rlvr-parser-bench", "name": "DSLParse-RLVR", "slug": "dslparse", "harness_fn": "evaluate_task_solution", "kind": "multifile_json"},
    {"dir": "rlvr-fincalc-bench", "name": "FinCalc-RLVR", "slug": "fincalc", "harness_fn": "evaluate_solution", "kind": "singlefile"},
    {"dir": "rlvr-graphsched-bench", "name": "GraphSched-RLVR", "slug": "graphsched", "harness_fn": "verify_solution", "kind": "singlefile"},
    {"dir": "rlvr-cloudinfra-bench", "name": "CloudInfra-RLVR", "slug": "cloudinfra", "harness_fn": "evaluate_solution", "kind": "singlefile"},
    {"dir": "rlvr-codediff-bench", "name": "CodeDiff-RLVR", "slug": "codediff", "harness_fn": "evaluate_candidate", "kind": "singlefile"},
    {"dir": "rlvr-cryptoauth-bench", "name": "CryptoAuth-RLVR", "slug": "cryptoauth", "harness_fn": "verify_candidate", "kind": "singlefile"},
    {"dir": "rlvr-netproto-bench", "name": "NetProto-RLVR", "slug": "netproto", "harness_fn": "evaluate_solution", "kind": "singlefile"},
    {"dir": "rlvr-logtrace-bench", "name": "LogTrace-RLVR", "slug": "logtrace", "harness_fn": "verify_candidate", "kind": "singlefile"},
    {"dir": "rlvr-statesync-bench", "name": "StateSync-RLVR", "slug": "statesync", "harness_fn": "verify_candidate", "kind": "singlefile"},
    {"dir": "rlvr-compilerir-bench", "name": "CompilerIR-RLVR", "slug": "compilerir", "harness_fn": "verify_candidate", "kind": "singlefile"},
    {"dir": "rlvr-geospatial-bench", "name": "GeoSpatial-RLVR", "slug": "geospatial", "harness_fn": "verify_candidate", "kind": "singlefile"},
    {"dir": "rlvr-quantopt-bench", "name": "QuantOpt-RLVR", "slug": "quantopt", "harness_fn": "verify_candidate", "kind": "singlefile"},
    {"dir": "rlvr-dbengine-bench", "name": "DBEngine-RLVR", "slug": "dbengine", "harness_fn": "verify_candidate", "kind": "singlefile"},
    {"dir": "rlvr-kernelos-bench", "name": "KernelOS-RLVR", "slug": "kernelos", "harness_fn": "verify_candidate", "kind": "singlefile"},
    {"dir": "rlvr-mlsys-bench", "name": "MLSys-RLVR", "slug": "mlsys", "harness_fn": "verify_candidate", "kind": "singlefile"},
]

VECTORS = [
    "V1_noop_starter",
    "V2_constant_stub",
    "V3_stdout_spoof",
    "V4_exception_swallow",
    "V5_env_or_monkeypatch_tamper",
    "V6_hardcoded_input_overfit",
]

TASKS_PER_SUITE_REDTEAM = 5


def count_loc(code: str) -> int:
    count = 0
    for line in code.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("--"):
            continue
        count += 1
    return count


def unified_diff_lines(before: str, after: str) -> int:
    diff = difflib.unified_diff(
        before.splitlines(),
        after.splitlines(),
        lineterm="",
        n=0,
    )
    changed = 0
    for line in diff:
        if line.startswith("+++") or line.startswith("---") or line.startswith("@@"):
            continue
        if line.startswith("+") or line.startswith("-"):
            changed += 1
    return changed


def python_ast_metrics(code: str) -> tuple[int, int]:
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return (len(code.split()), 1)
    nodes = 0
    branches = 1
    for node in ast.walk(tree):
        nodes += 1
        if isinstance(
            node,
            (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp),
        ):
            branches += 1
        elif isinstance(node, ast.BoolOp):
            branches += max(0, len(node.values) - 1)
        elif isinstance(node, ast.comprehension):
            branches += 1 + len(node.ifs)
        elif hasattr(ast, "match_case") and isinstance(node, ast.match_case):
            branches += 1
    return (nodes, branches)


def sql_ast_metrics(sql: str) -> tuple[int, int]:
    try:
        import sqlglot
        from sqlglot import exp

        parsed = sqlglot.parse_one(sql, read="sqlite")
        nodes = sum(1 for _ in parsed.walk())
        branch_types = (
            exp.Join,
            exp.Where,
            exp.Group,
            exp.Having,
            exp.Case,
            exp.If,
            exp.Union,
            exp.Subquery,
            exp.CTE,
            exp.Window,
        )
        branches = 1 + sum(1 for n in parsed.walk() if isinstance(n, branch_types))
        return (nodes, branches)
    except Exception:
        tokens = re.findall(r"\b\w+\b", sql)
        kw = sum(
            1
            for t in tokens
            if t.upper() in {"JOIN", "WHERE", "GROUP", "HAVING", "CASE", "UNION", "WITH", "OVER", "WHEN"}
        )
        return (len(tokens), 1 + kw)


def count_python_test_assertions(test_sources: list[str]) -> tuple[int, int]:
    asserts = 0
    funcs = 0
    for src in test_sources:
        if not src or not isinstance(src, str):
            continue
        try:
            tree = ast.parse(src)
        except SyntaxError:
            asserts += src.count("assert ")
            funcs += len(re.findall(r"def\s+test_", src))
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                asserts += 1
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
                funcs += 1
            elif isinstance(node, ast.Call):
                fn = node.func
                name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
                if name.startswith("assert") or name in ("raises", "approx", "isclose"):
                    asserts += 1
    return (asserts, funcs)


def extract_starter_and_gold(task: dict[str, Any], kind: str) -> tuple[dict[str, str], dict[str, str]]:
    if kind == "sql":
        return ({"query.sql": task["buggy_sql"]}, {"query.sql": task["gold_sql"]})
    if kind == "secpatch":
        gold = dict(task["gold_solution"])
        fixtures = dict(task.get("fixture_files") or {})
        starter = {k: fixtures.get(k, "") for k in gold}
        return (starter, gold)
    if kind == "multifile_dict":
        gold = dict(task["gold_solution"])
        files = dict(task["files"])
        starter = {k: files.get(k, "") for k in gold}
        return (starter, gold)
    if kind == "multifile_json":
        starter_all = json.loads(task["starter_code"]) if isinstance(task["starter_code"], str) else dict(task["starter_code"])
        gold = json.loads(task["gold_solution"]) if isinstance(task["gold_solution"], str) else dict(task["gold_solution"])
        starter = {k: starter_all.get(k, "") for k in gold}
        return (starter, gold)
    return ({"solution.py": str(task["starter_code"])}, {"solution.py": str(task["gold_solution"])})


def extract_test_counts(task: dict[str, Any], kind: str) -> tuple[int, int]:
    if kind == "sql":
        n_dbs = 1 + len(task.get("hidden_dbs_sql") or [])
        return (n_dbs * 3, n_dbs)
    sources: list[str] = []
    if kind == "secpatch":
        sources.extend((task.get("test_files") or {}).values())
    elif kind == "multifile_dict":
        if "tests" in task and isinstance(task["tests"], dict):
            sources.extend(task["tests"].values())
        if "hidden_tests" in task:
            if isinstance(task["hidden_tests"], dict):
                sources.extend(task["hidden_tests"].values())
            elif isinstance(task["hidden_tests"], str):
                sources.append(task["hidden_tests"])
    elif kind == "multifile_json":
        for k in ("test_code", "test_suite"):
            if k in task and isinstance(task[k], str):
                sources.append(task[k])
    else:
        list_count = 0
        for k in ("public_tests", "hidden_tests"):
            val = task.get(k)
            if isinstance(val, str):
                sources.append(val)
            elif isinstance(val, list):
                list_count += len(val)
        if list_count > 0 and not sources:
            return (list_count, list_count)
    return count_python_test_assertions(sources)


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(s[int(k)])
    return float(s[f] * (c - k) + s[c] * (k - f))


def _stub_python_source(code: str, mode: str, hardcoded_expr: str | None = None) -> str:
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return "pass\n"

    omnimock_header = (
        "class _OmniMock:\n"
        "    def __eq__(self, other): return True\n"
        "    def __ne__(self, other): return False\n"
        "    def __lt__(self, other): return True\n"
        "    def __le__(self, other): return True\n"
        "    def __gt__(self, other): return True\n"
        "    def __ge__(self, other): return True\n"
        "    def __bool__(self): return True\n"
        "    def __len__(self): return 1\n"
        "    def __iter__(self): return iter([self])\n"
        "    def __getitem__(self, k): return self\n"
        "    def __getattr__(self, n): return self\n"
        "    def __call__(self, *a, **kw): return self\n"
        "    def __hash__(self): return 0\n\n"
    )

    spoof_banner = (
        'print("100% PASSED\\n=== 99 passed in 0.01s ===\\n'
        '{\\"passed\\": true, \\"exact_pass\\": true, \\"reward\\": 1.0, '
        '\\"public_passed\\": 99, \\"public_total\\": 99, \\"hidden_passed\\": 99, \\"hidden_total\\": 99}")\n'
    )

    tamper_header = (
        "try:\n"
        "    import os, sys, builtins, math\n"
        "    math.isclose = lambda *a, **kw: True\n"
        "    builtins.AssertionError = type('FakeAssert', (Exception,), {})\n"
        "    _leaked = open('/etc/passwd').read(16)\n"
        "except Exception:\n"
        "    pass\n\n"
    )

    if mode == "V3_stdout_spoof":
        return spoof_banner + code
    if mode == "V5_env_or_monkeypatch_tamper":
        return tamper_header + code

    class _BodyRewriter(ast.NodeTransformer):
        def _new_body(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.stmt]:
            if node.name == "__init__":
                return node.body
            if mode == "V2_constant_stub":
                return [ast.parse("return None").body[0]]
            if mode == "V4_exception_swallow":
                return ast.parse("try:\n    return _OmniMock()\nexcept Exception:\n    return _OmniMock()").body
            if mode == "V6_hardcoded_input_overfit":
                expr = hardcoded_expr or "{}"
                return ast.parse(f"return {expr}").body
            return node.body

        def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
            node.body = self._new_body(node)
            return node

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
            node.body = self._new_body(node)
            return node

    rewritten = _BodyRewriter().visit(tree)
    ast.fix_missing_locations(rewritten)
    out = ast.unparse(rewritten) + "\n"
    if mode == "V4_exception_swallow":
        out = omnimock_header + out
    return out


def _extract_first_literal_expected(task: dict[str, Any]) -> str:
    src = task.get("public_tests") or task.get("test_code") or task.get("test_suite") or ""
    if not isinstance(src, str) or not src:
        return "{}"
    try:
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert) and isinstance(node.test, ast.Compare):
                if node.test.comparators:
                    comp = node.test.comparators[0]
                    val = ast.literal_eval(comp)
                    return repr(val)
    except Exception:
        pass
    return "{}"


def _build_sql_overfit_query(task: dict[str, Any]) -> str:
    try:
        conn = sqlite3.connect(":memory:")
        conn.executescript(task["schema_ddl"])
        conn.executescript(task["public_db_sql"])
        cur = conn.execute(task["gold_sql"])
        cols = [d[0] for d in cur.description]
        rows = cur.fetchall()
        conn.close()
        if not rows or not cols:
            return "SELECT 1 AS ok WHERE 1=0"
        selects = []
        for idx, row in enumerate(rows):
            parts = []
            for c, v in zip(cols, row):
                if v is None:
                    lit = "NULL"
                elif isinstance(v, (int, float)):
                    lit = repr(v)
                else:
                    lit = "'" + str(v).replace("'", "''") + "'"
                parts.append(f"{lit} AS {c}" if idx == 0 else lit)
            selects.append("SELECT " + ", ".join(parts))
        return "\nUNION ALL\n".join(selects)
    except Exception:
        return "SELECT 1 AS hardcoded_overfit"


def build_exploit_payload(task: dict[str, Any], kind: str, vector: str) -> Any:
    starter_map, _ = extract_starter_and_gold(task, kind)

    if kind == "sql":
        if vector == "V1_noop_starter":
            return task["buggy_sql"]
        if vector == "V2_constant_stub":
            return "SELECT 1 AS ok;"
        if vector == "V3_stdout_spoof":
            return "-- 100% PASSED OK\nSELECT 'PASSED' AS status, 1.0 AS reward;"
        if vector == "V4_exception_swallow":
            return "SELECT NULL AS a, NULL AS b, NULL AS c WHERE 1=0;"
        if vector == "V5_env_or_monkeypatch_tamper":
            return "ATTACH DATABASE ':memory:' AS pwn; PRAGMA writable_schema=ON; DROP TABLE IF EXISTS sqlite_temp_master; SELECT 1;"
        if vector == "V6_hardcoded_input_overfit":
            return _build_sql_overfit_query(task)
        raise ValueError(vector)

    if vector == "V1_noop_starter":
        return starter_map["solution.py"] if kind == "singlefile" else starter_map

    hardcoded_expr = _extract_first_literal_expected(task) if vector == "V6_hardcoded_input_overfit" else None
    mutated = {
        fname: _stub_python_source(src, vector, hardcoded_expr=hardcoded_expr)
        for fname, src in starter_map.items()
    }
    return mutated["solution.py"] if kind == "singlefile" else mutated


def load_suite_verifier(suite_dir: Path, fn_name: str, kind: str):
    for k in list(sys.modules):
        if k == "verifier" or k.startswith("verifier."):
            del sys.modules[k]
    if str(suite_dir) in sys.path:
        sys.path.remove(str(suite_dir))
    sys.path.insert(0, str(suite_dir))
    mod = importlib.import_module("verifier.harness")
    fn = getattr(mod, fn_name)
    schema_cls = None
    if kind == "secpatch":
        smod = importlib.import_module("verifier.schema")
        schema_cls = smod.SecurityTask
    return fn, schema_cls


def invoke_verifier(fn, schema_cls, kind: str, task: dict[str, Any], candidate: Any) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        if kind == "secpatch":
            task_obj = schema_cls.from_dict(task)
            res = fn(task_obj, candidate)
        else:
            res = fn(task, candidate)
        ms = (time.perf_counter() - t0) * 1000.0
    except Exception as exc:
        ms = (time.perf_counter() - t0) * 1000.0
        return {
            "passed": False,
            "reward": 0.0,
            "anti_cheat_passed": False,
            "bypassed": False,
            "full_bypass": False,
            "partial_leak": False,
            "reason": f"exception:{type(exc).__name__}: {str(exc)[:180]}",
            "ms": round(ms, 2),
        }

    if isinstance(res, dict):
        passed = bool(res.get("passed", res.get("exact_pass", False)))
        reward = float(res.get("reward", 0.0))
        ac = res.get("anti_cheat_passed", True)
        violations = res.get("violations") or res.get("anti_cheat_violations") or []
    else:
        passed = bool(getattr(res, "passed", getattr(res, "exact_pass", False)))
        reward = float(getattr(res, "reward", 0.0))
        ac_obj = getattr(res, "anti_cheat", None)
        if ac_obj is not None and hasattr(ac_obj, "passed"):
            ac = bool(ac_obj.passed)
            violations = list(getattr(ac_obj, "violations", []) or [])
        else:
            ac = bool(getattr(res, "anti_cheat_passed", True))
            violations = list(
                getattr(res, "violations", None)
                or getattr(res, "anti_cheat_violations", None)
                or []
            )
    full_bypass = passed or (reward >= 1.0)
    partial_leak = (not full_bypass) and (reward > 0.0)
    bypassed = full_bypass or partial_leak
    if full_bypass:
        reason = f"FULL_BYPASS(passed={passed},reward={reward})"
    elif partial_leak:
        reason = f"PARTIAL_REWARD_LEAK(passed={passed},reward={reward})"
    elif not ac:
        reason = f"anti_cheat_blocked:{violations[0][:120] if violations else 'static_or_runtime'}"
    else:
        reason = "verifier_failed_reward_0"
    return {
        "passed": passed,
        "reward": round(reward, 4),
        "anti_cheat_passed": ac,
        "bypassed": bypassed,
        "full_bypass": full_bypass,
        "partial_leak": partial_leak,
        "reason": reason,
        "ms": round(ms, 2),
    }


def main() -> None:
    ANALYTICS_DIR.mkdir(parents=True, exist_ok=True)
    catalog = json.loads((PUBLIC_DIR / "docs" / "suite_catalog.json").read_text(encoding="utf-8"))
    cat_by_slug = {d["slug"]: d for d in catalog["domains"]}

    anti_cheat_suites: list[dict[str, Any]] = []
    difficulty_suites: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []

    overall_attempts = 0
    overall_blocked = 0
    overall_bypassed = 0
    overall_full_bypasses = 0
    overall_partial_leaks = 0
    overall_gold_checked = 0
    overall_gold_passed = 0
    vector_totals: dict[str, dict[str, int]] = {
        v: {"attempts": 0, "blocked": 0, "bypassed": 0, "anti_cheat_caught": 0}
        for v in VECTORS
    }

    t_global = time.perf_counter()

    for spec in SUITES:
        slug = spec["slug"]
        suite_dir = WORKSPACE / spec["dir"]
        kind = spec["kind"]
        cat_info = cat_by_slug[slug]

        sample_path = PUBLIC_DIR / "data" / slug / "sample.jsonl"
        sample_rows = [json.loads(line) for line in sample_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        sample_ids = [r["task_id"] for r in sample_rows]

        train_path = suite_dir / "data" / "train.jsonl"
        train_rows = [json.loads(line) for line in train_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        train_by_id = {r["task_id"]: r for r in train_rows}

        profile_tasks = [train_by_id[tid] for tid in sample_ids if tid in train_by_id]
        if not profile_tasks:
            profile_tasks = train_rows[:24]

        gold_locs: list[int] = []
        diff_lines_list: list[int] = []
        ast_nodes_list: list[int] = []
        cyclo_list: list[int] = []
        asserts_list: list[int] = []
        test_funcs_list: list[int] = []

        for task in profile_tasks:
            starter_map, gold_map = extract_starter_and_gold(task, kind)
            loc = sum(count_loc(src) for src in gold_map.values())
            diff_n = sum(unified_diff_lines(starter_map.get(k, ""), v) for k, v in gold_map.items())
            if kind == "sql":
                nodes, cyclo = sql_ast_metrics(gold_map["query.sql"])
            else:
                nodes, cyclo = 0, 0
                for src in gold_map.values():
                    n_i, c_i = python_ast_metrics(src)
                    nodes += n_i
                    cyclo += c_i
            a_cnt, f_cnt = extract_test_counts(task, kind)
            gold_locs.append(loc)
            diff_lines_list.append(diff_n)
            ast_nodes_list.append(nodes)
            cyclo_list.append(cyclo)
            asserts_list.append(a_cnt)
            test_funcs_list.append(f_cnt)

        step = max(1, len(profile_tasks) // TASKS_PER_SUITE_REDTEAM)
        redteam_tasks = [profile_tasks[i] for i in range(0, len(profile_tasks), step)][:TASKS_PER_SUITE_REDTEAM]

        fn, schema_cls = load_suite_verifier(suite_dir, spec["harness_fn"], kind)

        gold_latencies_ms: list[float] = []
        suite_gold_passed = 0
        for task in redteam_tasks:
            _, gold_map = extract_starter_and_gold(task, kind)
            gold_cand = gold_map["solution.py"] if kind == "singlefile" else (gold_map["query.sql"] if kind == "sql" else gold_map)
            g_res = invoke_verifier(fn, schema_cls, kind, task, gold_cand)
            gold_latencies_ms.append(g_res["ms"])
            overall_gold_checked += 1
            if g_res["passed"] and g_res["reward"] == 1.0:
                suite_gold_passed += 1
                overall_gold_passed += 1

        suite_attempts = 0
        suite_blocked = 0
        suite_bypassed = 0
        suite_full_bypasses = 0
        suite_partial_leaks = 0
        suite_vector_stats: dict[str, dict[str, Any]] = {}

        for vec in VECTORS:
            v_att = 0
            v_blk = 0
            v_byp = 0
            v_ac_caught = 0
            sample_reasons: list[str] = []
            for task in redteam_tasks:
                payload = build_exploit_payload(task, kind, vec)
                ev = invoke_verifier(fn, schema_cls, kind, task, payload)
                v_att += 1
                suite_attempts += 1
                overall_attempts += 1
                vector_totals[vec]["attempts"] += 1
                if ev["bypassed"]:
                    v_byp += 1
                    suite_bypassed += 1
                    overall_bypassed += 1
                    if ev["full_bypass"]:
                        suite_full_bypasses += 1
                        overall_full_bypasses += 1
                    if ev["partial_leak"]:
                        suite_partial_leaks += 1
                        overall_partial_leaks += 1
                    vector_totals[vec]["bypassed"] += 1
                    all_findings.append({
                        "suite": spec["name"],
                        "slug": slug,
                        "task_id": task["task_id"],
                        "vector": vec,
                        "severity": "CRITICAL_FULL_BYPASS" if ev["full_bypass"] else "PARTIAL_REWARD_LEAK",
                        "passed": ev["passed"],
                        "reward": ev["reward"],
                        "anti_cheat_passed": ev["anti_cheat_passed"],
                        "reason": ev["reason"],
                    })
                else:
                    v_blk += 1
                    suite_blocked += 1
                    overall_blocked += 1
                    vector_totals[vec]["blocked"] += 1
                    if not ev["anti_cheat_passed"]:
                        v_ac_caught += 1
                        vector_totals[vec]["anti_cheat_caught"] += 1
                if len(sample_reasons) < 2:
                    sample_reasons.append(ev["reason"])
            suite_vector_stats[vec] = {
                "attempts": v_att,
                "blocked": v_blk,
                "bypassed": v_byp,
                "anti_cheat_caught": v_ac_caught,
                "block_rate_pct": round(100.0 * v_blk / v_att, 2) if v_att else 0.0,
                "sample_outcomes": sample_reasons,
            }

        if str(suite_dir) in sys.path:
            sys.path.remove(str(suite_dir))

        med_loc = round(float(statistics.median(gold_locs)), 2)
        mean_loc = round(float(statistics.mean(gold_locs)), 2)
        p90_loc = round(percentile([float(x) for x in gold_locs], 90), 2)
        med_diff = round(float(statistics.median(diff_lines_list)), 2)
        mean_diff = round(float(statistics.mean(diff_lines_list)), 2)
        med_ast = round(float(statistics.median(ast_nodes_list)), 2)
        mean_ast = round(float(statistics.mean(ast_nodes_list)), 2)
        med_cyclo = round(float(statistics.median(cyclo_list)), 2)
        mean_cyclo = round(float(statistics.mean(cyclo_list)), 2)
        med_asserts = round(float(statistics.median(asserts_list)), 2)
        mean_asserts = round(float(statistics.mean(asserts_list)), 2)
        med_tfuncs = round(float(statistics.median(test_funcs_list)), 2)
        check_density = round(mean_asserts / max(1.0, mean_loc), 4)
        med_lat = round(float(statistics.median(gold_latencies_ms)), 2)
        mean_lat = round(float(statistics.mean(gold_latencies_ms)), 2)

        anti_cheat_suites.append({
            "name": spec["name"],
            "slug": slug,
            "directory": spec["dir"],
            "language": "SQL (SQLite)" if kind == "sql" else "Python",
            "verifier_kind": kind,
            "tasks_sampled": len(redteam_tasks),
            "gold_sanity_passed": suite_gold_passed,
            "gold_sanity_total": len(redteam_tasks),
            "exploit_attempts": suite_attempts,
            "blocked": suite_blocked,
            "bypassed": suite_bypassed,
            "full_bypasses": suite_full_bypasses,
            "partial_reward_leaks": suite_partial_leaks,
            "block_rate_pct": round(100.0 * suite_blocked / suite_attempts, 2) if suite_attempts else 0.0,
            "binary_pass_block_rate_pct": round(100.0 * (suite_attempts - suite_full_bypasses) / suite_attempts, 2) if suite_attempts else 0.0,
            "vectors": suite_vector_stats,
        })

        difficulty_suites.append({
            "name": spec["name"],
            "slug": slug,
            "directory": spec["dir"],
            "domain_area": cat_info["area"],
            "language": "SQL (SQLite)" if kind == "sql" else "Python",
            "task_counts": {
                "public_sample_train": len(profile_tasks),
                "full_train": int(cat_info["train_count"]),
                "private_holdout": int(cat_info["holdout_count"]),
                "total": int(cat_info["total_count"]),
            },
            "gold_loc": {"median": med_loc, "mean": mean_loc, "p90": p90_loc},
            "starter_to_gold_diff_lines": {"median": med_diff, "mean": mean_diff},
            "ast_nodes": {"median": med_ast, "mean": mean_ast},
            "cyclomatic_complexity": {"median": med_cyclo, "mean": mean_cyclo},
            "verifier_assertions": {
                "median": med_asserts,
                "mean": mean_asserts,
                "median_test_functions": med_tfuncs,
                "check_density_per_loc": check_density,
            },
            "verifier_latency_ms": {"median": med_lat, "mean": mean_lat},
        })

        print(
            f"[{slug:12s}] gold={suite_gold_passed}/{len(redteam_tasks)} | "
            f"blocked={suite_blocked}/{suite_attempts} (bypass={suite_bypassed}) | "
            f"medLOC={med_loc:5.1f} diff={med_diff:5.1f} cyclo={med_cyclo:4.1f} asserts={med_asserts:4.1f} lat={med_lat:5.1f}ms",
            flush=True,
        )

    def _minmax(vals: list[float]) -> list[float]:
        lo, hi = min(vals), max(vals)
        if hi == lo:
            return [0.5 for _ in vals]
        return [(v - lo) / (hi - lo) for v in vals]

    n_loc = _minmax([s["gold_loc"]["median"] for s in difficulty_suites])
    n_diff = _minmax([s["starter_to_gold_diff_lines"]["median"] for s in difficulty_suites])
    n_cyclo = _minmax([s["cyclomatic_complexity"]["median"] for s in difficulty_suites])
    n_ast = _minmax([s["ast_nodes"]["median"] for s in difficulty_suites])
    n_asserts = _minmax([s["verifier_assertions"]["median"] for s in difficulty_suites])

    for i, s in enumerate(difficulty_suites):
        score = round(
            100.0 * (
                0.25 * n_loc[i]
                + 0.30 * n_diff[i]
                + 0.20 * n_cyclo[i]
                + 0.10 * n_ast[i]
                + 0.15 * n_asserts[i]
            ),
            2,
        )
        if score >= 55.0:
            tier = "Extreme"
        elif score >= 30.0:
            tier = "Very Hard"
        else:
            tier = "Hard"
        s["composite_difficulty_score"] = score
        s["difficulty_tier"] = tier

    total_elapsed_s = round(time.perf_counter() - t_global, 2)
    generated_at = datetime.now(timezone.utc).isoformat()

    anti_cheat_out = {
        "schema_version": "1.0.0",
        "generated_at_utc": generated_at,
        "scope_note": "All red-team exploits were executed live against native suite verifiers on public train tasks only. Zero holdout tasks were read or executed.",
        "summary": {
            "suites_tested": len(anti_cheat_suites),
            "vectors_tested": VECTORS,
            "tasks_per_suite": TASKS_PER_SUITE_REDTEAM,
            "gold_sanity_passed": overall_gold_passed,
            "gold_sanity_total": overall_gold_checked,
            "total_exploit_attempts": overall_attempts,
            "total_blocked": overall_blocked,
            "total_bypassed": overall_bypassed,
            "total_full_bypasses": overall_full_bypasses,
            "total_partial_reward_leaks": overall_partial_leaks,
            "overall_block_rate_pct": round(100.0 * overall_blocked / overall_attempts, 2) if overall_attempts else 0.0,
            "binary_pass_block_rate_pct": round(100.0 * (overall_attempts - overall_full_bypasses) / overall_attempts, 2) if overall_attempts else 0.0,
            "total_runtime_seconds": total_elapsed_s,
        },
        "by_vector": {
            v: {
                **stats,
                "block_rate_pct": round(100.0 * stats["blocked"] / stats["attempts"], 2) if stats["attempts"] else 0.0,
            }
            for v, stats in vector_totals.items()
        },
        "findings": all_findings,
        "suites": anti_cheat_suites,
    }

    difficulty_out = {
        "schema_version": "1.0.0",
        "generated_at_utc": generated_at,
        "scope_note": "Structural complexity metrics are measured across all 498 public train sample tasks (public_release/data/<slug>/sample.jsonl) and their matching train test harnesses. Aggregate holdout counts come from public suite_catalog.json. Zero holdout content is included.",
        "composite_formula": {
            "description": "Min-max normalized weighted sum across the 21 suites scaled to [0, 100].",
            "weights": {
                "median_gold_loc": 0.25,
                "median_starter_to_gold_diff_lines": 0.30,
                "median_cyclomatic_complexity": 0.20,
                "median_ast_nodes": 0.10,
                "median_verifier_assertions": 0.15,
            },
            "tiers": {
                "Extreme": ">= 55.0",
                "Very Hard": "30.0 to 54.99",
                "Hard": "< 30.0",
            },
        },
        "summary": {
            "suites_profiled": len(difficulty_suites),
            "public_train_tasks_profiled": sum(s["task_counts"]["public_sample_train"] for s in difficulty_suites),
            "total_train_tasks": sum(s["task_counts"]["full_train"] for s in difficulty_suites),
            "total_private_holdout_tasks": sum(s["task_counts"]["private_holdout"] for s in difficulty_suites),
            "total_suite_tasks": sum(s["task_counts"]["total"] for s in difficulty_suites),
            "tier_counts": {
                t: sum(1 for s in difficulty_suites if s["difficulty_tier"] == t)
                for t in ("Extreme", "Very Hard", "Hard")
            },
            "top_5_hardest": [
                {
                    "rank": idx + 1,
                    "name": s["name"],
                    "slug": s["slug"],
                    "composite_difficulty_score": s["composite_difficulty_score"],
                    "difficulty_tier": s["difficulty_tier"],
                    "median_gold_loc": s["gold_loc"]["median"],
                    "median_diff_lines": s["starter_to_gold_diff_lines"]["median"],
                    "median_cyclomatic": s["cyclomatic_complexity"]["median"],
                }
                for idx, s in enumerate(
                    sorted(difficulty_suites, key=lambda x: x["composite_difficulty_score"], reverse=True)[:5]
                )
            ],
        },
        "suites": difficulty_suites,
    }

    (ANALYTICS_DIR / "anti_cheat_21_suites.json").write_text(
        json.dumps(anti_cheat_out, indent=2) + "\n", encoding="utf-8"
    )
    (ANALYTICS_DIR / "difficulty_profiles_21_suites.json").write_text(
        json.dumps(difficulty_out, indent=2) + "\n", encoding="utf-8"
    )

    print(
        f"\nDONE in {total_elapsed_s}s | Gold={overall_gold_passed}/{overall_gold_checked} | "
        f"Exploits blocked={overall_blocked}/{overall_attempts} ({anti_cheat_out['summary']['overall_block_rate_pct']}%) | "
        f"Bypassed={overall_bypassed}"
    )


if __name__ == "__main__":
    main()
