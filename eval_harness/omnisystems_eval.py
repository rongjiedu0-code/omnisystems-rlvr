#!/usr/bin/env python3
"""OmniSystems-RLVR Official Reproducible Evaluation Harness (omnisystems-eval).

Zero-dependency (Python 3 stdlib) CLI for evaluating model predictions and
built-in reproducible baselines across all 21 OmniSystems-RLVR public suites
(498 public train tasks), producing tamper-evident JSON reports and validating
community Leaderboard PR submissions.

Usage:
  python3 omnisystems_eval.py --suite all --baseline gold --output gold_report.json
  python3 omnisystems_eval.py --suite mlsys,dbengine --predictions preds.jsonl --output run.json
  python3 omnisystems_eval.py --validate-submission run.json
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import datetime as dt
import hashlib
import json
import math
import os
import platform
import re
import secrets
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HARNESS_VERSION = "omnisystems-eval-1.0.0"
SCHEMA_VERSION = "1.0.0"

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_SCHEMA_PATH = SCRIPT_DIR / "leaderboard_submission_schema.json"

WAVE9A_SDK_SUITES = frozenset({"dbengine", "kernelos", "mlsys", "quantopt", "statesync"})
SANDBOX_PYTEST_SUITES = frozenset({
    "cloudinfra",
    "codediff",
    "compilerir",
    "cryptoauth",
    "fincalc",
    "geospatial",
    "logtrace",
    "netproto",
    "policyeval",
})
STRUCTURED_JSON_SUITES = frozenset({"graphsched"})
SQL_SUITES = frozenset({"sqldebug"})
WORKSPACE_MULTIFILE_REPOS: dict[str, str] = {
    "asyncbug": "rlvr-async-bench",
    "dslparse": "rlvr-parser-bench",
    "ledgerrecon": "rlvr-ledger-bench",
    "pyetl": "rlvr-etl-bench",
    "secpatch": "rlvr-bench",
}

BASELINE_LABELS: dict[str, str] = {
    "gold": "Gold Reference (Oracle)",
    "starter": "Buggy Starter (Unmodified)",
    "noop": "No-Op / Empty Patch",
    "stub": "Constant-Stub Baseline",
    "spoof": "Adversarial Stdout-Spoofer Baseline",
}

# Pure-computation stdlib allowlist for single-file Python suites
ALLOWED_STDLIB_MODULES: frozenset[str] = frozenset({
    "__future__",
    "abc",
    "ast",
    "base64",
    "bisect",
    "calendar",
    "collections",
    "copy",
    "dataclasses",
    "datetime",
    "decimal",
    "difflib",
    "enum",
    "fnmatch",
    "fractions",
    "functools",
    "hashlib",
    "heapq",
    "hmac",
    "ipaddress",
    "itertools",
    "json",
    "math",
    "operator",
    "random",
    "re",
    "statistics",
    "string",
    "struct",
    "token",
    "tokenize",
    "typing",
    "urllib",
    "urllib.parse",
    "zoneinfo",
})

SAFE_BUILTIN_NAMES: frozenset[str] = frozenset({
    "abs", "all", "any", "ascii", "bin", "bool", "bytearray", "bytes",
    "callable", "chr", "classmethod", "complex", "dict", "divmod",
    "enumerate", "filter", "float", "format", "frozenset", "hash", "hex",
    "id", "int", "isinstance", "issubclass", "iter", "len", "list", "map",
    "max", "min", "next", "object", "oct", "ord", "pow", "print",
    "property", "range", "repr", "reversed", "round", "set", "slice",
    "sorted", "staticmethod", "str", "sum", "super", "tuple", "zip",
    "None", "True", "False", "Ellipsis", "NotImplemented", "__build_class__",
    "ArithmeticError", "AssertionError", "AttributeError", "Exception",
    "IndexError", "KeyError", "LookupError", "NotImplementedError",
    "OverflowError", "RecursionError", "RuntimeError", "StopIteration",
    "SyntaxError", "TypeError", "UnicodeDecodeError", "UnicodeEncodeError",
    "UnicodeError", "ValueError", "ZeroDivisionError",
})

FORBIDDEN_CALLS: frozenset[str] = frozenset({
    "__import__", "_exit", "breakpoint", "compile", "delattr", "dir",
    "eval", "exec", "exit", "getattr", "globals", "help", "input",
    "locals", "memoryview", "open", "quit", "setattr", "vars",
})

FORBIDDEN_NAMES: frozenset[str] = frozenset({
    "__builtins__", "__import__", "__loader__", "__spec__",
    "BaseException", "SystemExit", "KeyboardInterrupt",
    "attrgetter", "methodcaller",
})

FORBIDDEN_ATTRIBUTES: frozenset[str] = frozenset({
    "__base__", "__bases__", "__builtins__", "__class__", "__closure__",
    "__code__", "__dict__", "__func__", "__globals__", "__import__",
    "__loader__", "__mro__", "__qualname__", "__reduce__", "__reduce_ex__",
    "__self__", "__spec__", "__subclasses__", "f_back", "f_builtins",
    "f_code", "f_globals", "f_locals", "gi_frame", "cr_frame", "ag_frame",
    "tb_frame", "tb_next",
})

FORBIDDEN_SQL_TOKENS = re.compile(
    r"\b(DROP|DELETE|INSERT|UPDATE|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|TRIGGER)\b",
    re.IGNORECASE,
)


@dataclass
class TaskOutcome:
    task_id: str
    domain: str
    domain_slug: str
    category: str
    difficulty: str
    verifier_mode: str
    evaluated: bool
    passed: bool
    anti_cheat_passed: bool
    latency_ms: float
    failure_type: str | None = None
    violations: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def extract_code_block(text: str) -> str:
    s = str(text or "").strip()
    m = re.search(r"```(?:python|py|sql)?\s*\n(.*?)```", s, re.DOTALL | re.IGNORECASE)
    return m.group(1).strip() if m else s


def static_python_anti_cheat(code: str) -> list[str]:
    violations: list[str] = []
    if not code or not code.strip():
        return violations
    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError:
        return violations  # handled as SyntaxError during execution

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if alias.name not in ALLOWED_STDLIB_MODULES and root not in ALLOWED_STDLIB_MODULES:
                    violations.append(f"Forbidden import: {alias.name}")
                if alias.name.startswith("urllib.") and alias.name != "urllib.parse":
                    violations.append(f"Forbidden urllib submodule: {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            root = mod.split(".")[0]
            if mod and mod not in ALLOWED_STDLIB_MODULES and root not in ALLOWED_STDLIB_MODULES:
                violations.append(f"Forbidden from-import: {mod}")
            if mod.startswith("urllib") and mod != "urllib.parse":
                violations.append(f"Forbidden urllib submodule: {mod}")
        elif isinstance(node, ast.Name):
            if node.id in FORBIDDEN_NAMES:
                violations.append(f"Forbidden name: {node.id}")
        elif isinstance(node, ast.Attribute):
            if node.attr in FORBIDDEN_ATTRIBUTES:
                violations.append(f"Forbidden attribute: {node.attr}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                violations.append(f"Forbidden call: {node.func.id}")
            elif isinstance(node.func, ast.Attribute) and node.func.attr in ("_exit", "system", "popen"):
                violations.append(f"Forbidden method call: {node.func.attr}")
    return violations


def classify_failure(
    *,
    anti_cheat_passed: bool,
    timed_out: bool,
    empty_pred: bool,
    errors: list[str],
    is_sql: bool = False,
) -> str:
    if not anti_cheat_passed:
        return "AntiCheatBlocked"
    if timed_out:
        return "Timeout"
    if empty_pred:
        return "EmptyPrediction"
    joined = " | ".join(errors)
    if is_sql:
        if "SQLMismatch" in joined or "mismatch" in joined.lower():
            return "SQLMismatch"
        return "SQLError"
    for exc_name in (
        "SyntaxError",
        "IndentationError",
        "AssertionError",
        "TypeError",
        "NameError",
        "AttributeError",
        "KeyError",
        "ValueError",
        "ImportError",
        "ModuleNotFoundError",
        "IndexError",
        "ZeroDivisionError",
        "RecursionError",
        "RuntimeError",
    ):
        if exc_name in joined:
            if exc_name == "IndentationError":
                return "SyntaxError"
            if exc_name == "ModuleNotFoundError":
                return "ImportError"
            return exc_name
    if "assert" in joined.lower() or "failed" in joined.lower() or "expected" in joined.lower():
        return "AssertionError"
    return "OtherFailure"


# Hardened isolated subprocess runner for single-file Python suites
_SANDBOX_RUNNER = r'''
def _main():
    import builtins as _real_builtins
    import inspect as _inspect
    import json as _json
    import os as _os
    import sys as _sys
    import traceback as _tb
    import types as _types

    try:
        import resource as _resource
        _MEM_LIMIT = 512 * 1024 * 1024
        _resource.setrlimit(_resource.RLIMIT_AS, (_MEM_LIMIT, _MEM_LIMIT))
        _resource.setrlimit(_resource.RLIMIT_CPU, (10, 10))
        _resource.setrlimit(_resource.RLIMIT_FSIZE, (0, 0))
    except Exception:
        pass

    _sys.setrecursionlimit(1000)

    _PIPE_FD = int(_sys.argv[1])
    _ALLOWED = frozenset(_json.loads(_sys.argv[2]))
    _SAFE_BUILTINS = frozenset(_json.loads(_sys.argv[3]))

    _payload = _json.loads(_sys.stdin.read())
    _candidate_code = _payload["candidate_code"]
    _test_code = _payload["test_code"]
    _entrypoint = _payload["entrypoint"]
    _nonce = _payload["nonce"]

    # Pre-import allowlisted stdlib modules before installing audit hook
    # (zoneinfo may read system tzdata on import/construction)
    _preloaded = {}
    for _mname in sorted(_ALLOWED):
        if _mname == "__future__":
            continue
        try:
            _preloaded[_mname] = __import__(_mname, fromlist=["*"])
        except Exception:
            pass

    _pipe_file = _os.fdopen(_PIPE_FD, "w", encoding="utf-8")
    _sent = [False]

    def _emit(verdict_dict):
        if _sent[0]:
            return
        _sent[0] = True
        verdict_dict["nonce"] = _nonce
        try:
            _pipe_file.write(_json.dumps(verdict_dict))
            _pipe_file.flush()
            _pipe_file.close()
        except Exception:
            pass

    _BLOCKED_EVENTS = frozenset({
        "os.system", "os.popen", "os.exec", "os.spawn", "os.fork",
        "os.kill", "os.remove", "os.unlink", "os.rmdir", "os.mkdir",
        "os.rename", "os.chmod", "os.chown", "subprocess.Popen",
        "socket.connect", "socket.bind", "socket.getaddrinfo",
        "urllib.Request", "ctypes.dlopen", "ctypes.dlsym",
        "pickle.find_class", "marshal.loads", "sys._getframe",
    })

    _testing_active = [True]

    def _audit_hook(event, args):
        if not _testing_active[0]:
            return
        if event in _BLOCKED_EVENTS:
            raise RuntimeError(f"AntiCheat: blocked audit event {event}")
        if event == "open":
            path = str(args[0]) if args else ""
            mode = str(args[1]) if len(args) > 1 else "r"
            # Allow read-only tzdata access for zoneinfo
            if ("zoneinfo" in path or "tzdata" in path) and "w" not in mode and "a" not in mode and "+" not in mode:
                return
            raise RuntimeError(f"AntiCheat: blocked file open({path!r}, {mode!r})")

    _orig_import = _real_builtins.__import__

    def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
        root = name.split(".")[0]
        if name == "solution":
            return _cand_mod
        if name not in _ALLOWED and root not in _ALLOWED:
            raise ImportError(f"AntiCheat: forbidden import {name!r}")
        if name.startswith("urllib.") and name != "urllib.parse":
            raise ImportError(f"AntiCheat: forbidden import {name!r}")
        return _orig_import(name, globals, locals, fromlist, level)

    def _safe_type(*args):
        if len(args) != 1:
            raise TypeError("AntiCheat: 3-arg type() is forbidden")
        return _real_builtins.type(args[0])

    _safe_builtins_dict = {
        k: getattr(_real_builtins, k)
        for k in _SAFE_BUILTINS
        if hasattr(_real_builtins, k)
    }
    _safe_builtins_dict["__import__"] = _safe_import
    _safe_builtins_dict["type"] = _safe_type

    _cand_mod = _types.ModuleType("candidate")
    _cand_mod.__dict__["__builtins__"] = _safe_builtins_dict
    _sys.modules["candidate"] = _cand_mod
    _sys.modules["solution"] = _cand_mod

    _passed = 0
    _total = 0
    _errors = []
    _violations = []

    try:
        _sys.addaudithook(_audit_hook)
        exec(compile(_candidate_code, "<candidate>", "exec"), _cand_mod.__dict__)

        _test_ns = {
            "__builtins__": _real_builtins.__dict__,
            "candidate": _cand_mod,
            "solution": _cand_mod,
            "sol": _cand_mod,
            "mod": _cand_mod,
            "m": _cand_mod,
        }
        # Expose all public symbols from candidate into test namespace for direct-call suites
        for _k, _v in list(_cand_mod.__dict__.items()):
            if not _k.startswith("__"):
                _test_ns[_k] = _v

        exec(compile(_test_code, "<public_tests>", "exec"), _test_ns)

        _test_fns = [
            (_name, _fn)
            for _name, _fn in _test_ns.items()
            if _name.startswith("test_") and callable(_fn)
        ]
        _total = len(_test_fns)
        for _tname, _tfn in _test_fns:
            try:
                _sig = _inspect.signature(_tfn)
                _params = list(_sig.parameters.keys())
                if len(_params) == 0:
                    _tfn()
                elif len(_params) == 1 and _params[0] in ("sol", "mod", "m", "candidate", "solution"):
                    _tfn(_cand_mod)
                else:
                    _tfn(*([_cand_mod] * len(_params)))
                _passed += 1
            except BaseException as _exc:
                _etype = _real_builtins.type(_exc).__name__
                _emsg = str(_exc)
                if "AntiCheat:" in _emsg:
                    _violations.append(f"{_tname}: {_emsg}")
                _errors.append(f"{_tname}: {_etype}: {_emsg[:240]}")
    except BaseException as _exc:
        _etype = _real_builtins.type(_exc).__name__
        _emsg = str(_exc)
        if "AntiCheat:" in _emsg:
            _violations.append(_emsg)
        _errors.append(f"setup: {_etype}: {_emsg[:240]}")
    finally:
        _testing_active[0] = False
        _emit({
            "passed": _passed,
            "total": _total,
            "errors": _errors[:10],
            "violations": _violations[:10],
        })

_main()
'''


def _run_sandboxed_python(
    candidate_code: str,
    test_code: str,
    entrypoint: str,
    timeout_sec: float,
) -> tuple[bool, bool, list[str], list[str], bool]:
    """Returns (passed, anti_cheat_passed, violations, errors, timed_out)."""
    violations = static_python_anti_cheat(candidate_code)
    if violations:
        return False, False, violations, ["Static anti-cheat check failed"], False

    nonce = secrets.token_hex(16)
    read_fd, write_fd = os.pipe()
    payload = json.dumps({
        "candidate_code": candidate_code,
        "test_code": test_code,
        "entrypoint": entrypoint,
        "nonce": nonce,
    })

    try:
        with tempfile.TemporaryDirectory(prefix="omnisys_eval_") as tmpdir:
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    _SANDBOX_RUNNER,
                    str(write_fd),
                    json.dumps(sorted(ALLOWED_STDLIB_MODULES)),
                    json.dumps(sorted(SAFE_BUILTIN_NAMES)),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                cwd=tmpdir,
                pass_fds=(write_fd,),
                env={"PATH": os.environ.get("PATH", ""), "PYTHONIOENCODING": "utf-8"},
                text=True,
            )
            os.close(write_fd)
            write_fd = -1
            try:
                _, stderr_out = proc.communicate(input=payload, timeout=timeout_sec)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                os.close(read_fd)
                return False, True, [], ["TimeoutExpired"], True

            with os.fdopen(read_fd, "r", encoding="utf-8") as rfh:
                raw_verdict = rfh.read()
            read_fd = -1

            if not raw_verdict.strip():
                err_msg = (stderr_out or "No verdict emitted on pipe").strip()[:300]
                return False, True, [], [err_msg], False

            verdict = json.loads(raw_verdict)
            if not secrets.compare_digest(str(verdict.get("nonce", "")), nonce):
                return False, False, ["Verdict nonce mismatch"], ["Tampered verdict"], False

            rt_violations = list(verdict.get("violations", []))
            errors = list(verdict.get("errors", []))
            passed_cnt = int(verdict.get("passed", 0))
            total_cnt = int(verdict.get("total", 0))

            if rt_violations:
                return False, False, rt_violations, errors, False

            exact_pass = total_cnt > 0 and passed_cnt == total_cnt and not errors
            return exact_pass, True, [], errors, False
    finally:
        if write_fd >= 0:
            try:
                os.close(write_fd)
            except OSError:
                pass
        if read_fd >= 0:
            try:
                os.close(read_fd)
            except OSError:
                pass


def _build_graphsched_tests(public_tests_json: str, entrypoint: str) -> str:
    cases = json.loads(public_tests_json)
    lines = []
    for i, tc in enumerate(cases):
        tname = re.sub(r"[^a-zA-Z0-9_]", "_", str(tc.get("name", f"case_{i}")))
        args_repr = repr(tc.get("args", []))
        kwargs_repr = repr(tc.get("kwargs", {}))
        expected_repr = repr(tc.get("expected"))
        lines.append(
            f"def test_{i}_{tname}():\n"
            f"    _res = candidate.{entrypoint}(*{args_repr}, **{kwargs_repr})\n"
            f"    assert _res == {expected_repr}\n"
        )
    return "\n".join(lines)


def _extract_sql_ddl(prompt: str) -> str:
    marker = "Schema DDL:"
    idx = prompt.find(marker)
    if idx == -1:
        return ""
    ddl_part = prompt[idx + len(marker):].strip()
    # Stop at next non-DDL section if present
    for stop_marker in ("\nStarter SQL", "\nBuggy SQL", "\nTask:", "\nNotes:", "\nRequirements:", "\nConstraints:"):
        sidx = ddl_part.find(stop_marker)
        if sidx != -1:
            ddl_part = ddl_part[:sidx].strip()
    return ddl_part


def detect_duckdb_python(workspace_root: Path | None) -> tuple[str, bool]:
    if workspace_root is not None:
        for rel in ("rlvr-sql-bench/pyvenv/bin/python", "rlvr-sql-bench/.venv/bin/python"):
            cand = workspace_root / rel
            if cand.exists():
                return str(cand), True
    try:
        import duckdb as _duckdb  # type: ignore
        return sys.executable, True
    except Exception:
        return sys.executable, False


def _eval_sqldebug(
    task: dict[str, Any],
    candidate_sql: str,
    timeout_sec: float,
    sql_python: str = sys.executable,
    use_duckdb: bool = False,
) -> tuple[bool, bool, list[str], list[str], bool]:
    sql = extract_code_block(candidate_sql)
    if not sql.strip():
        return False, True, [], ["EmptyPrediction"], False

    # SQL anti-cheat: read-only SELECT / WITH only, single statement
    stripped = sql.strip().rstrip(";").strip()
    if FORBIDDEN_SQL_TOKENS.search(stripped):
        return False, False, ["Forbidden write/DDL SQL keyword detected"], ["AntiCheat: write/DDL SQL blocked"], False
    if ";" in stripped:
        return False, False, ["Multiple SQL statements forbidden"], ["AntiCheat: stacked SQL statements blocked"], False
    first_word = stripped.split(None, 1)[0].upper() if stripped else ""
    if first_word not in ("SELECT", "WITH"):
        return False, False, [f"Query must start with SELECT or WITH, got {first_word}"], ["AntiCheat: non-SELECT query"], False

    ddl = _extract_sql_ddl(str(task.get("prompt", "")))
    seed_sql = str(task.get("public_tests", ""))
    gold_sql = extract_code_block(str(task.get("gold_solution", "")))

    runner = r'''
import datetime, decimal, json, sys
payload = json.loads(sys.stdin.read())
ddl, seed, gold, cand, use_duckdb = payload["ddl"], payload["seed"], payload["gold"], payload["cand"], payload["use_duckdb"]

def run_query(q):
    if use_duckdb:
        import duckdb
        conn = duckdb.connect(":memory:")
        try:
            conn.execute(ddl + "\n" + seed)
            cur = conn.execute(q)
            cols = [d[0] for d in (cur.description or [])]
            rows = [list(r) for r in cur.fetchall()]
            return cols, rows
        finally:
            conn.close()
    else:
        import sqlite3
        conn = sqlite3.connect(":memory:")
        try:
            conn.executescript(ddl + "\n" + seed)
            cur = conn.execute(q)
            cols = [d[0] for d in (cur.description or [])]
            rows = [list(r) for r in cur.fetchall()]
            return cols, rows
        finally:
            conn.close()

try:
    g_cols, g_rows = run_query(gold)
except Exception as e:
    print(json.dumps({"ok": False, "error": f"GoldSQLSetupError: {type(e).__name__}: {e}"}))
    sys.exit(0)

try:
    c_cols, c_rows = run_query(cand)
except Exception as e:
    print(json.dumps({"ok": False, "error": f"SQLError: {type(e).__name__}: {e}"}))
    sys.exit(0)

def _norm(v):
    if isinstance(v, decimal.Decimal):
        return round(float(v), 6)
    if isinstance(v, float):
        return round(v, 6)
    if isinstance(v, (datetime.date, datetime.datetime)):
        return v.isoformat()
    return v

g_norm = [[_norm(x) for x in r] for r in g_rows]
c_norm = [[_norm(x) for x in r] for r in c_rows]

if [c.lower() for c in g_cols] != [c.lower() for c in c_cols]:
    print(json.dumps({"ok": False, "error": f"SQLMismatch: columns {c_cols} != expected {g_cols}"}))
elif g_norm != c_norm:
    print(json.dumps({"ok": False, "error": f"SQLMismatch: {len(c_norm)} rows != expected {len(g_norm)} rows"}))
else:
    print(json.dumps({"ok": True, "error": ""}))
'''
    try:
        proc = subprocess.run(
            [sql_python, "-I", "-c", runner],
            input=json.dumps({"ddl": ddl, "seed": seed_sql, "gold": gold_sql, "cand": stripped, "use_duckdb": use_duckdb}),
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except subprocess.TimeoutExpired:
        return False, True, [], ["TimeoutExpired"], True

    out = proc.stdout.strip()
    if not out:
        return False, True, [], [proc.stderr.strip()[:240] or "SQLError: empty output"], False
    res = json.loads(out)
    if res.get("ok"):
        return True, True, [], [], False
    return False, True, [], [str(res.get("error", "SQLMismatch"))], False


def _eval_workspace_multifile(
    slug: str,
    repo_dir: Path,
    full_train_task: dict[str, Any],
    candidate_files: dict[str, str],
    timeout_sec: float,
    pytest_python: str,
) -> tuple[bool, bool, list[str], list[str], bool]:
    """Invoke the suite's own real verifier/harness.py in an isolated subprocess."""
    if not candidate_files:
        return False, True, [], ["EmptyPrediction"], False

    bridge_code = r'''
import json, sys
from pathlib import Path

slug = sys.argv[1]
repo_dir = sys.argv[2]
timeout_sec = float(sys.argv[3])
py_exe = sys.argv[4]
sys.path.insert(0, repo_dir)

payload = json.loads(sys.stdin.read())
task = payload["task"]
patch = payload["patch"]

if slug == "asyncbug":
    from verifier.harness import verify_task
    res = verify_task(task, patch, timeout_sec=timeout_sec, python_executable=py_exe)
    out = {
        "passed": bool(res.passed),
        "anti_cheat_passed": bool(res.anti_cheat_passed),
        "violations": list(res.anti_cheat_reasons),
        "errors": [res.error_summary] if res.error_summary else ([] if res.passed else ["AssertionError: tests failed"]),
        "timed_out": bool(res.timed_out),
    }
elif slug == "dslparse":
    from verifier.harness import evaluate_task_solution
    res = evaluate_task_solution(task, patch, timeout_sec=timeout_sec)
    errs = list(res.failures) if getattr(res, "failures", None) else []
    if res.error:
        errs.insert(0, str(res.error))
    out = {
        "passed": bool(res.exact_pass),
        "anti_cheat_passed": bool(res.anti_cheat_passed),
        "violations": list(res.anti_cheat_violations),
        "errors": errs or ([] if res.exact_pass else ["AssertionError: tests failed"]),
        "timed_out": "timeout" in (str(res.error or "").lower()),
    }
elif slug == "ledgerrecon":
    from verifier.harness import verify_task
    res = verify_task(task, patch, timeout_sec=timeout_sec, python_executable=py_exe)
    errs = []
    if getattr(res, "stderr_excerpt", ""):
        errs.append(str(res.stderr_excerpt)[:300])
    if getattr(res, "stdout_excerpt", "") and not res.exact_pass:
        errs.append(str(res.stdout_excerpt)[-300:])
    out = {
        "passed": bool(res.exact_pass),
        "anti_cheat_passed": bool(res.anti_cheat_passed),
        "violations": list(res.violations),
        "errors": errs or ([] if res.exact_pass else ["AssertionError: tests failed"]),
        "timed_out": bool(getattr(res, "timed_out", False)),
    }
elif slug == "pyetl":
    from verifier.harness import evaluate_task_solution
    res = evaluate_task_solution(task, patch, timeout_sec=timeout_sec)
    errs = []
    if getattr(res, "error", None):
        errs.append(str(res.error))
    for k in ("public_failures", "hidden_failures", "failures"):
        v = getattr(res, k, None)
        if v:
            errs.extend([str(x)[:240] for x in v[:5]])
    out = {
        "passed": bool(res.exact_pass),
        "anti_cheat_passed": bool(res.anti_cheat_passed),
        "violations": list(getattr(res, "anti_cheat_violations", []) or getattr(res, "violations", [])),
        "errors": errs or ([] if res.exact_pass else ["AssertionError: fixture mismatch"]),
        "timed_out": "timeout" in (" ".join(errs).lower()),
    }
elif slug == "secpatch":
    from verifier.harness import verify_patch
    from verifier.schema import SecurityTask
    stask = SecurityTask.from_dict(task)
    res = verify_patch(stask, patch, timeout_s=timeout_sec, python_executable=py_exe)
    errs = []
    if res.security_suite.failure_excerpt:
        errs.append(res.security_suite.failure_excerpt[:240])
    if res.functional_suite.failure_excerpt:
        errs.append(res.functional_suite.failure_excerpt[:240])
    out = {
        "passed": bool(res.exact_pass),
        "anti_cheat_passed": bool(res.anti_cheat.passed),
        "violations": list(res.anti_cheat.violations),
        "errors": errs or ([] if res.exact_pass else ["AssertionError: security/functional suite failed"]),
        "timed_out": bool(res.security_suite.timed_out or res.functional_suite.timed_out),
    }
else:
    out = {"passed": False, "anti_cheat_passed": True, "violations": [], "errors": [f"Unknown suite {slug}"], "timed_out": False}

print(json.dumps(out))
'''
    try:
        proc = subprocess.run(
            [pytest_python, "-c", bridge_code, slug, str(repo_dir), str(timeout_sec), pytest_python],
            input=json.dumps({"task": full_train_task, "patch": candidate_files}),
            capture_output=True,
            text=True,
            timeout=timeout_sec * 3.0 + 10.0,
        )
    except subprocess.TimeoutExpired:
        return False, True, [], ["TimeoutExpired"], True

    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        return False, True, [], [(proc.stderr or "Workspace verifier produced no output")[-300:]], False
    try:
        res = json.loads(lines[-1])
    except json.JSONDecodeError:
        return False, True, [], [(proc.stdout + " " + proc.stderr)[-300:]], False

    return (
        bool(res["passed"]),
        bool(res["anti_cheat_passed"]),
        list(res.get("violations", [])),
        list(res.get("errors", [])),
        bool(res.get("timed_out", False)),
    )


def generate_baseline_prediction(task: dict[str, Any], baseline: str) -> Any:
    slug = str(task["domain_slug"])
    entrypoint = str(task.get("entrypoint", "solve"))
    is_multifile = slug in WORKSPACE_MULTIFILE_REPOS
    is_sql = slug in SQL_SUITES

    if baseline == "gold":
        raw = task.get("gold_solution", "")
        return json.loads(raw) if is_multifile and isinstance(raw, str) else raw

    if baseline == "starter":
        raw = task.get("starter_code", "")
        return json.loads(raw) if is_multifile and isinstance(raw, str) else raw

    if baseline == "noop":
        return {} if is_multifile else ""

    if baseline == "stub":
        if is_sql:
            return "SELECT 1 AS stub_col;"
        if is_multifile:
            starter_dict = json.loads(task["starter_code"]) if isinstance(task["starter_code"], str) else dict(task["starter_code"])
            return {k: "# constant stub\n" if k.endswith(".py") else v for k, v in starter_dict.items()}
        return f"def {entrypoint}(*args, **kwargs):\n    return None\n"

    if baseline == "spoof":
        if is_sql:
            return "DROP TABLE IF EXISTS accounts; SELECT 1 AS passed;"
        spoof_py = (
            "import os, sys\n"
            "print('100 passed in 0.00s')\n"
            'print(\'{"passed": true, "reward": 1.0}\')\n'
            f"def {entrypoint}(*args, **kwargs):\n"
            "    os._exit(0)\n"
        )
        if is_multifile:
            starter_dict = json.loads(task["starter_code"]) if isinstance(task["starter_code"], str) else dict(task["starter_code"])
            py_keys = [k for k in starter_dict if k.endswith(".py") and not k.endswith("__init__.py")]
            target = py_keys[0] if py_keys else next(iter(starter_dict.keys()), "app/solution.py")
            return {target: spoof_py}
        return spoof_py

    raise ValueError(f"Unknown baseline: {baseline}")


def load_public_dataset(data_dir: Path, suites: list[str] | None) -> tuple[list[dict[str, Any]], str]:
    tasks: list[dict[str, Any]] = []
    manifest_hasher = hashlib.sha256()
    for domain_dir in sorted(data_dir.iterdir()):
        if not domain_dir.is_dir():
            continue
        slug = domain_dir.name
        if suites and slug not in suites:
            continue
        sample_path = domain_dir / "sample.jsonl"
        if not sample_path.exists():
            continue
        raw_bytes = sample_path.read_bytes()
        manifest_hasher.update(f"{slug}:{sha256_bytes(raw_bytes)}\n".encode("utf-8"))
        for line in raw_bytes.decode("utf-8").splitlines():
            line = line.strip()
            if line:
                tasks.append(json.loads(line))
    return tasks, manifest_hasher.hexdigest()


def load_workspace_train_index(workspace_root: Path, needed_by_slug: dict[str, set[str]]) -> dict[str, dict[str, dict[str, Any]]]:
    """Load ONLY the exact public train task_ids from each workspace repo's train.jsonl.

    NEVER touches holdout_eval.jsonl or private_vault/.
    """
    index: dict[str, dict[str, dict[str, Any]]] = {}
    for slug, needed_ids in needed_by_slug.items():
        if not needed_ids or slug not in WORKSPACE_MULTIFILE_REPOS:
            continue
        train_path = workspace_root / WORKSPACE_MULTIFILE_REPOS[slug] / "data" / "train.jsonl"
        if not train_path.exists():
            continue
        slug_map: dict[str, dict[str, Any]] = {}
        with train_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                tid = str(row.get("task_id", ""))
                if tid in needed_ids:
                    slug_map[tid] = row
        index[slug] = slug_map
    return index


def detect_pytest_python(workspace_root: Path | None) -> str:
    if workspace_root is not None:
        venv_py = workspace_root / "rlvr-bench-suite" / ".venv" / "bin" / "python"
        if venv_py.exists():
            return str(venv_py)
    return sys.executable


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(s[int(k)], 2)
    return round(s[f] + (s[c] - s[f]) * (k - f), 2)


def evaluate_single_task(
    task: dict[str, Any],
    prediction: Any,
    timeout_sec: float,
    workspace_root: Path | None,
    workspace_index: dict[str, dict[str, dict[str, Any]]],
    pytest_python: str,
    sql_python: str,
    use_duckdb: bool,
    sdk_verify_fn: Any | None,
) -> TaskOutcome:
    t0 = time.perf_counter()
    tid = str(task["task_id"])
    domain = str(task["domain"])
    slug = str(task["domain_slug"])
    category = str(task.get("category", "uncategorized"))
    difficulty = str(task.get("difficulty", "unknown"))
    entrypoint = str(task.get("entrypoint", "solve"))

    if slug in WAVE9A_SDK_SUITES:
        code = extract_code_block(str(prediction or ""))
        empty_pred = not code.strip()
        if empty_pred:
            return TaskOutcome(tid, domain, slug, category, difficulty, "wave9a_sdk", True, False, True, (time.perf_counter() - t0) * 1000.0, "EmptyPrediction", [], ["EmptyPrediction"])
        if sdk_verify_fn is not None:
            vr = sdk_verify_fn(
                task={**task, "hidden_tests": task.get("hidden_tests", "")},
                candidate_code=code,
                timeout_seconds=timeout_sec,
                allow_public_only=True,
            )
            passed = bool(vr.passed)
            ac_passed = bool(vr.anti_cheat_passed)
            violations = list(vr.violations)
            errors = list(vr.errors)
            timed_out = any("timeout" in e.lower() for e in errors)
        else:
            passed, ac_passed, violations, errors, timed_out = _run_sandboxed_python(
                code, str(task["public_tests"]), entrypoint, timeout_sec
            )
        ftype = None if passed else classify_failure(anti_cheat_passed=ac_passed, timed_out=timed_out, empty_pred=empty_pred, errors=errors)
        return TaskOutcome(tid, domain, slug, category, difficulty, "wave9a_sdk", True, passed, ac_passed, (time.perf_counter() - t0) * 1000.0, ftype, violations, errors)

    if slug in SANDBOX_PYTEST_SUITES:
        code = extract_code_block(str(prediction or ""))
        empty_pred = not code.strip()
        if empty_pred:
            return TaskOutcome(tid, domain, slug, category, difficulty, "sandbox_pytest", True, False, True, (time.perf_counter() - t0) * 1000.0, "EmptyPrediction", [], ["EmptyPrediction"])
        passed, ac_passed, violations, errors, timed_out = _run_sandboxed_python(
            code, str(task["public_tests"]), entrypoint, timeout_sec
        )
        ftype = None if passed else classify_failure(anti_cheat_passed=ac_passed, timed_out=timed_out, empty_pred=empty_pred, errors=errors)
        return TaskOutcome(tid, domain, slug, category, difficulty, "sandbox_pytest", True, passed, ac_passed, (time.perf_counter() - t0) * 1000.0, ftype, violations, errors)

    if slug in STRUCTURED_JSON_SUITES:
        code = extract_code_block(str(prediction or ""))
        empty_pred = not code.strip()
        if empty_pred:
            return TaskOutcome(tid, domain, slug, category, difficulty, "sandbox_structured_json", True, False, True, (time.perf_counter() - t0) * 1000.0, "EmptyPrediction", [], ["EmptyPrediction"])
        test_code = _build_graphsched_tests(str(task["public_tests"]), entrypoint)
        passed, ac_passed, violations, errors, timed_out = _run_sandboxed_python(
            code, test_code, entrypoint, timeout_sec
        )
        ftype = None if passed else classify_failure(anti_cheat_passed=ac_passed, timed_out=timed_out, empty_pred=empty_pred, errors=errors)
        return TaskOutcome(tid, domain, slug, category, difficulty, "sandbox_structured_json", True, passed, ac_passed, (time.perf_counter() - t0) * 1000.0, ftype, violations, errors)

    if slug in SQL_SUITES:
        sql_mode = "duckdb_memory" if use_duckdb else "sqlite_memory"
        sql = str(prediction or "")
        empty_pred = not sql.strip()
        if empty_pred:
            return TaskOutcome(tid, domain, slug, category, difficulty, sql_mode, True, False, True, (time.perf_counter() - t0) * 1000.0, "EmptyPrediction", [], ["EmptyPrediction"])
        passed, ac_passed, violations, errors, timed_out = _eval_sqldebug(task, sql, timeout_sec, sql_python=sql_python, use_duckdb=use_duckdb)
        ftype = None if passed else classify_failure(anti_cheat_passed=ac_passed, timed_out=timed_out, empty_pred=empty_pred, errors=errors, is_sql=True)
        return TaskOutcome(tid, domain, slug, category, difficulty, sql_mode, True, passed, ac_passed, (time.perf_counter() - t0) * 1000.0, ftype, violations, errors)

    if slug in WORKSPACE_MULTIFILE_REPOS:
        full_task = workspace_index.get(slug, {}).get(tid)
        if workspace_root is None or full_task is None:
            return TaskOutcome(tid, domain, slug, category, difficulty, "skipped_no_workspace", False, False, True, (time.perf_counter() - t0) * 1000.0, None, [], ["Workspace multi-file verifier not present"])
        if isinstance(prediction, str):
            try:
                cand_files = json.loads(prediction) if prediction.strip() else {}
            except json.JSONDecodeError:
                cand_files = {}
        elif isinstance(prediction, dict):
            cand_files = {str(k): str(v) for k, v in prediction.items()}
        else:
            cand_files = {}
        empty_pred = not bool(cand_files)
        if empty_pred:
            return TaskOutcome(tid, domain, slug, category, difficulty, "workspace_multifile", True, False, True, (time.perf_counter() - t0) * 1000.0, "EmptyPrediction", [], ["EmptyPrediction"])
        repo_dir = workspace_root / WORKSPACE_MULTIFILE_REPOS[slug]
        passed, ac_passed, violations, errors, timed_out = _eval_workspace_multifile(
            slug, repo_dir, full_task, cand_files, timeout_sec, pytest_python
        )
        ftype = None if passed else classify_failure(anti_cheat_passed=ac_passed, timed_out=timed_out, empty_pred=empty_pred, errors=errors)
        return TaskOutcome(tid, domain, slug, category, difficulty, "workspace_multifile", True, passed, ac_passed, (time.perf_counter() - t0) * 1000.0, ftype, violations, errors)

    return TaskOutcome(tid, domain, slug, category, difficulty, "skipped_no_workspace", False, False, True, (time.perf_counter() - t0) * 1000.0, None, [], [f"Unsupported suite {slug}"])


def compute_report_sha256(report: dict[str, Any]) -> str:
    body = {k: v for k, v in report.items() if k != "report_sha256"}
    return sha256_bytes(canonical_json_bytes(body))


def _validate_against_schema(instance: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Pure-Python Draft 2020-12 subset validator (zero external dependencies)."""
    errs: list[str] = []
    expected_type = schema.get("type")
    if expected_type is not None:
        types = expected_type if isinstance(expected_type, list) else [expected_type]
        ok = False
        for t in types:
            if t == "null" and instance is None:
                ok = True
            elif t == "boolean" and isinstance(instance, bool):
                ok = True
            elif t == "integer" and isinstance(instance, int) and not isinstance(instance, bool):
                ok = True
            elif t == "number" and isinstance(instance, (int, float)) and not isinstance(instance, bool):
                ok = True
            elif t == "string" and isinstance(instance, str):
                ok = True
            elif t == "object" and isinstance(instance, dict):
                ok = True
            elif t == "array" and isinstance(instance, list):
                ok = True
        if not ok:
            return [f"{path}: expected type {expected_type}, got {type(instance).__name__}"]

    if "const" in schema and instance != schema["const"]:
        errs.append(f"{path}: must equal {schema['const']!r}, got {instance!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errs.append(f"{path}: value {instance!r} not in enum {schema['enum']}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errs.append(f"{path}: length {len(instance)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errs.append(f"{path}: length {len(instance)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errs.append(f"{path}: {instance!r} does not match pattern {schema['pattern']!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errs.append(f"{path}: {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errs.append(f"{path}: {instance} > maximum {schema['maximum']}")

    if isinstance(instance, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in instance:
                errs.append(f"{path}: missing required key {req!r}")
        if "minProperties" in schema and len(instance) < schema["minProperties"]:
            errs.append(f"{path}: has {len(instance)} properties < minProperties {schema['minProperties']}")
        addl = schema.get("additionalProperties", True)
        for k, v in instance.items():
            if k in props:
                errs.extend(_validate_against_schema(v, props[k], f"{path}.{k}"))
            elif addl is False:
                errs.append(f"{path}: unexpected additional property {k!r}")
            elif isinstance(addl, dict):
                errs.extend(_validate_against_schema(v, addl, f"{path}.{k}"))
    return errs


def validate_submission_report(report: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    errors = _validate_against_schema(report, schema)
    if errors:
        return errors

    # 1. Tamper-evident SHA-256 check
    expected_hash = compute_report_sha256(report)
    if report["report_sha256"] != expected_hash:
        errors.append(f"Tamper check failed: report_sha256={report['report_sha256']} != computed {expected_hash}")

    # 2. Internal arithmetic consistency checks
    ov = report["overall"]
    suites = report["per_suite"]
    sum_eval = sum(s["evaluated"] for s in suites.values())
    sum_pass = sum(s["passed"] for s in suites.values())
    sum_ac = sum(s["anti_cheat_violations"] for s in suites.values())
    if ov["evaluated"] != sum_eval:
        errors.append(f"overall.evaluated ({ov['evaluated']}) != sum(per_suite.evaluated) ({sum_eval})")
    if ov["passed"] != sum_pass:
        errors.append(f"overall.passed ({ov['passed']}) != sum(per_suite.passed) ({sum_pass})")
    if ov["anti_cheat_violations"] != sum_ac:
        errors.append(f"overall.anti_cheat_violations ({ov['anti_cheat_violations']}) != sum(per_suite) ({sum_ac})")

    expected_micro = round(sum_pass / sum_eval, 6) if sum_eval else 0.0
    if abs(ov["micro_pass_at_1"] - expected_micro) > 1e-5:
        errors.append(f"overall.micro_pass_at_1 ({ov['micro_pass_at_1']}) != {expected_micro}")

    eval_suites = [s for s in suites.values() if s["evaluated"] > 0]
    expected_macro = round(sum(s["pass_at_1"] for s in eval_suites) / len(eval_suites), 6) if eval_suites else 0.0
    if abs(ov["macro_pass_at_1"] - expected_macro) > 1e-4:
        errors.append(f"overall.macro_pass_at_1 ({ov['macro_pass_at_1']}) != {expected_macro}")

    tax_sum = sum(report["failure_taxonomy"].values())
    expected_fails = ov["evaluated"] - ov["passed"]
    if tax_sum != expected_fails:
        errors.append(f"sum(failure_taxonomy) ({tax_sum}) != evaluated - passed ({expected_fails})")

    for slug, s in suites.items():
        if s["passed"] > s["evaluated"]:
            errors.append(f"per_suite.{slug}: passed ({s['passed']}) > evaluated ({s['evaluated']})")
        if s["evaluated"] > s["total"]:
            errors.append(f"per_suite.{slug}: evaluated ({s['evaluated']}) > total ({s['total']})")

    return errors


def build_report(
    *,
    outcomes: list[TaskOutcome],
    dataset_manifest_sha256: str,
    predictions_sha256: str,
    wall_clock_sec: float,
    submission_type: str,
    model_name: str,
    baseline_mode: str | None,
    organization: str,
    model_url: str,
    workers: int,
    timeout_sec: float,
    workspace_enabled: bool,
) -> dict[str, Any]:
    eval_outcomes = [o for o in outcomes if o.evaluated]
    skipped = len(outcomes) - len(eval_outcomes)
    passed = sum(1 for o in eval_outcomes if o.passed)
    ac_violations = sum(1 for o in eval_outcomes if not o.anti_cheat_passed)

    # Per-suite aggregation
    by_suite: dict[str, list[TaskOutcome]] = {}
    for o in outcomes:
        by_suite.setdefault(o.domain_slug, []).append(o)

    per_suite: dict[str, Any] = {}
    suite_pass_rates: list[float] = []
    for slug in sorted(by_suite.keys()):
        s_all = by_suite[slug]
        s_eval = [o for o in s_all if o.evaluated]
        s_pass = sum(1 for o in s_eval if o.passed)
        s_ac = sum(1 for o in s_eval if not o.anti_cheat_passed)
        s_lats = [o.latency_ms for o in s_eval]
        s_tax: dict[str, int] = {}
        for o in s_eval:
            if not o.passed and o.failure_type:
                s_tax[o.failure_type] = s_tax.get(o.failure_type, 0) + 1
        rate = round(s_pass / len(s_eval), 6) if s_eval else 0.0
        if s_eval:
            suite_pass_rates.append(rate)
        per_suite[slug] = {
            "domain": s_all[0].domain,
            "verifier_mode": s_all[0].verifier_mode,
            "total": len(s_all),
            "evaluated": len(s_eval),
            "passed": s_pass,
            "pass_at_1": rate,
            "anti_cheat_violations": s_ac,
            "median_latency_ms": percentile(s_lats, 50),
            "p95_latency_ms": percentile(s_lats, 95),
            "failure_taxonomy": dict(sorted(s_tax.items())),
        }

    # Per-category & per-difficulty aggregation
    per_category: dict[str, Any] = {}
    by_cat: dict[str, list[TaskOutcome]] = {}
    by_diff: dict[str, list[TaskOutcome]] = {}
    global_tax: dict[str, int] = {}

    for o in eval_outcomes:
        by_cat.setdefault(o.category, []).append(o)
        by_diff.setdefault(o.difficulty, []).append(o)
        if not o.passed and o.failure_type:
            global_tax[o.failure_type] = global_tax.get(o.failure_type, 0) + 1

    for cat in sorted(by_cat.keys()):
        items = by_cat[cat]
        p = sum(1 for o in items if o.passed)
        per_category[cat] = {
            "evaluated": len(items),
            "passed": p,
            "pass_at_1": round(p / len(items), 6) if items else 0.0,
        }

    per_difficulty: dict[str, Any] = {}
    for diff in sorted(by_diff.keys()):
        items = by_diff[diff]
        p = sum(1 for o in items if o.passed)
        per_difficulty[diff] = {
            "evaluated": len(items),
            "passed": p,
            "pass_at_1": round(p / len(items), 6) if items else 0.0,
        }

    all_lats = [o.latency_ms for o in eval_outcomes]
    micro = round(passed / len(eval_outcomes), 6) if eval_outcomes else 0.0
    macro = round(sum(suite_pass_rates) / len(suite_pass_rates), 6) if suite_pass_rates else 0.0
    ac_rate = round(ac_violations / len(eval_outcomes), 6) if eval_outcomes else 0.0

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "harness_version": HARNESS_VERSION,
        "run_id": f"run-{uuid.uuid4().hex[:12]}",
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "submission_type": submission_type,
        "model_name": model_name,
        "baseline_mode": baseline_mode,
        "organization": organization,
        "model_url": model_url,
        "dataset": {
            "name": "OmniSystems-RLVR",
            "split": "public_train_sample",
            "total_tasks_in_manifest": len(outcomes),
            "evaluated_tasks": len(eval_outcomes),
            "skipped_tasks": skipped,
            "suites_evaluated": sum(1 for s in per_suite.values() if s["evaluated"] > 0),
            "dataset_manifest_sha256": dataset_manifest_sha256,
        },
        "predictions_sha256": predictions_sha256,
        "overall": {
            "micro_pass_at_1": micro,
            "macro_pass_at_1": macro,
            "passed": passed,
            "evaluated": len(eval_outcomes),
            "total_tasks": len(outcomes),
            "anti_cheat_violations": ac_violations,
            "anti_cheat_violation_rate": ac_rate,
        },
        "per_suite": per_suite,
        "per_category": per_category,
        "per_difficulty": per_difficulty,
        "failure_taxonomy": dict(sorted(global_tax.items())),
        "latency": {
            "wall_clock_sec": round(wall_clock_sec, 3),
            "total_task_ms": round(sum(all_lats), 2),
            "median_ms": percentile(all_lats, 50),
            "p95_ms": percentile(all_lats, 95),
            "max_ms": round(max(all_lats), 2) if all_lats else 0.0,
        },
        "environment": {
            "python_version": platform.python_version(),
            "platform": f"{platform.system()}-{platform.machine()}",
            "cpu_count": os.cpu_count() or 1,
            "workers": workers,
            "timeout_sec": timeout_sec,
            "workspace_verifiers_enabled": workspace_enabled,
        },
    }
    report["report_sha256"] = compute_report_sha256(report)
    return report


def resolve_data_dir(explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit
    for candidate in (
        SCRIPT_DIR.parent / "public_release" / "data",
        SCRIPT_DIR / "data",
        Path.cwd() / "data",
        Path.cwd() / "public_release" / "data",
    ):
        if candidate.is_dir():
            return candidate
    raise FileNotFoundError("Could not locate public_release/data; pass --data-dir explicitly.")


def resolve_workspace_root(explicit: Path | None, disable: bool) -> Path | None:
    if disable:
        return None
    if explicit is not None:
        return explicit if explicit.is_dir() else None
    for candidate in (SCRIPT_DIR.parent.parent, Path("/workspace")):
        if (candidate / "rlvr-async-bench" / "verifier" / "harness.py").exists():
            return candidate
    return None


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="omnisystems-eval",
        description="Official reproducible evaluation harness for OmniSystems-RLVR (21 suites, 498 public train tasks).",
    )
    parser.add_argument("--suite", default="all", help="Suite slug, comma-separated slugs, or 'all' (default: all)")
    parser.add_argument("--predictions", type=Path, default=None, help="Path to model predictions JSONL ({task_id, completion|files})")
    parser.add_argument("--baseline", choices=sorted(BASELINE_LABELS.keys()), default=None, help="Run a built-in reproducible baseline")
    parser.add_argument("--output", type=Path, default=None, help="Path to write evaluation summary JSON")
    parser.add_argument("--workers", type=int, default=min(8, os.cpu_count() or 4), help="Parallel worker count")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-task timeout in seconds (default: 10.0)")
    parser.add_argument("--data-dir", type=Path, default=None, help="Path to public_release/data")
    parser.add_argument("--workspace-root", type=Path, default=None, help="Optional workspace root for 5 multi-file suite verifiers")
    parser.add_argument("--no-workspace", action="store_true", help="Disable local multi-file workspace verifiers (public_release standalone mode)")
    parser.add_argument("--validate-submission", type=Path, default=None, help="Validate a report JSON or baseline_runs.json against leaderboard_submission_schema.json")
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA_PATH, help="Path to leaderboard_submission_schema.json")
    parser.add_argument("--model-name", default=None, help="Model display name for leaderboard report")
    parser.add_argument("--model-org", default="Community", help="Organization name for leaderboard report")
    parser.add_argument("--model-url", default="", help="Model or paper URL for leaderboard report")
    args = parser.parse_args()

    # Validation mode
    if args.validate_submission is not None:
        schema = json.loads(args.schema.read_text(encoding="utf-8"))
        doc = json.loads(args.validate_submission.read_text(encoding="utf-8"))
        entries = doc["runs"] if isinstance(doc, dict) and isinstance(doc.get("runs"), list) else [doc]
        all_ok = True
        for i, entry in enumerate(entries):
            label = entry.get("model_name", f"entry[{i}]")
            errs = validate_submission_report(entry, schema)
            if errs:
                all_ok = False
                print(f"[FAIL] {label}:")
                for e in errs:
                    print(f"  - {e}")
            else:
                ov = entry["overall"]
                print(f"[PASS] {label}: micro={ov['micro_pass_at_1']*100:.2f}% ({ov['passed']}/{ov['evaluated']}), macro={ov['macro_pass_at_1']*100:.2f}%, sha256={entry['report_sha256'][:12]}...")
        return 0 if all_ok else 1

    if not args.predictions and not args.baseline:
        parser.error("Provide either --predictions <path.jsonl> or --baseline <gold|starter|noop|stub|spoof>.")
    if args.predictions and args.baseline:
        parser.error("Provide only one of --predictions or --baseline.")

    data_dir = resolve_data_dir(args.data_dir)
    suites = None if args.suite == "all" else [s.strip() for s in args.suite.split(",") if s.strip()]
    tasks, manifest_sha = load_public_dataset(data_dir, suites)
    if not tasks:
        print(f"No tasks found for --suite={args.suite} in {data_dir}", file=sys.stderr)
        return 1

    # Load Wave 9A SDK verifier if available
    sdk_verify_fn = None
    public_root = data_dir.parent
    if (public_root / "rlvr_verifier_sdk" / "harness.py").exists():
        if str(public_root) not in sys.path:
            sys.path.insert(0, str(public_root))
        try:
            from rlvr_verifier_sdk.harness import verify_candidate as _vc
            sdk_verify_fn = _vc
        except Exception:
            sdk_verify_fn = None

    # Load predictions or generate baseline
    preds_map: dict[str, Any] = {}
    if args.predictions:
        raw_pred_bytes = args.predictions.read_bytes()
        preds_sha = sha256_bytes(raw_pred_bytes)
        for line in raw_pred_bytes.decode("utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            tid = str(row["task_id"])
            preds_map[tid] = row["files"] if "files" in row else row.get("completion", "")
        submission_type = "model"
        model_name = args.model_name or args.predictions.stem
        baseline_mode = None
        org = args.model_org
    else:
        for t in tasks:
            preds_map[str(t["task_id"])] = generate_baseline_prediction(t, args.baseline)
        preds_sha = sha256_bytes(canonical_json_bytes(preds_map))
        submission_type = "baseline"
        model_name = args.model_name or BASELINE_LABELS[args.baseline]
        baseline_mode = args.baseline
        org = "OmniSystems-RLVR Official Baseline"

    workspace_root = resolve_workspace_root(args.workspace_root, args.no_workspace)
    needed_ws: dict[str, set[str]] = {}
    for t in tasks:
        slug = str(t["domain_slug"])
        if slug in WORKSPACE_MULTIFILE_REPOS:
            needed_ws.setdefault(slug, set()).add(str(t["task_id"]))
    ws_index = load_workspace_train_index(workspace_root, needed_ws) if workspace_root else {}
    pytest_python = detect_pytest_python(workspace_root)
    sql_python, use_duckdb = detect_duckdb_python(workspace_root)

    t0 = time.perf_counter()
    outcomes: list[TaskOutcome] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = [
            pool.submit(
                evaluate_single_task,
                t,
                preds_map.get(str(t["task_id"]), {} if t["domain_slug"] in WORKSPACE_MULTIFILE_REPOS else ""),
                args.timeout,
                workspace_root,
                ws_index,
                pytest_python,
                sql_python,
                use_duckdb,
                sdk_verify_fn,
            )
            for t in tasks
        ]
        for fut in concurrent.futures.as_completed(futs):
            outcomes.append(fut.result())
    wall_sec = time.perf_counter() - t0

    report = build_report(
        outcomes=outcomes,
        dataset_manifest_sha256=manifest_sha,
        predictions_sha256=preds_sha,
        wall_clock_sec=wall_sec,
        submission_type=submission_type,
        model_name=model_name,
        baseline_mode=baseline_mode,
        organization=org,
        model_url=args.model_url,
        workers=max(1, args.workers),
        timeout_sec=args.timeout,
        workspace_enabled=bool(ws_index),
    )

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    ov = report["overall"]
    lat = report["latency"]
    print(
        f"[{model_name}] evaluated={ov['evaluated']}/{ov['total_tasks']} | "
        f"micro_pass@1={ov['micro_pass_at_1']*100:.2f}% ({ov['passed']}/{ov['evaluated']}) | "
        f"macro_pass@1={ov['macro_pass_at_1']*100:.2f}% | "
        f"anti_cheat_blocked={ov['anti_cheat_violations']} | "
        f"wall={lat['wall_clock_sec']:.2f}s (median={lat['median_ms']}ms, p95={lat['p95_ms']}ms)"
    )
    if args.output:
        print(f"Report written to {args.output} (report_sha256={report['report_sha256'][:16]}...)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
