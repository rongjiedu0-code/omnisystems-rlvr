"""Isolated subprocess verification harness for OmniSystems-RLVR (Wave 9A Hardened).

Security invariants:
1. Static AST + lexical anti-cheat check runs first.
2. Zero-file execution: runs in isolated 'python3 -I -c' subprocess with clean env,
   empty temp working directory, RLIMIT_AS (512 MB), RLIMIT_CPU (10s),
   RLIMIT_FSIZE (0), bounded recursion limit (1000), and parent wall-clock timeout.
3. Candidate and test sources are streamed exclusively over stdin; ZERO test,
   runner, or sentinel files are ever written to disk.
4. All runner state lives inside _main() locals; globals().clear() runs and
   'os' / raw sources are deleted BEFORE candidate execution.
5. 'sys.addaudithook' is installed permanently BEFORE executing candidate code
   (no mutable disable flag), blocking ALL file opens (including integer FDs),
   OS/process/network/ctypes/frame/gc/compile/dynamic-exec/urllib/atexit/marshal/
   pickle events, and non-allowlisted imports.
6. Allowlisted stdlib modules are pre-imported and snapshotted before candidate
   execution; any monkeypatching of stdlib module attributes (e.g. math.isclose,
   json.dumps, copy.deepcopy) is detected and rejected immediately.
7. Candidate executes in a fresh ModuleType with strict SAFE_BUILTIN_NAMES
   allowlist + 1-arg-only safe type() + allowlisted __import__. Tests receive a
   decoupled candidate_proxy namespace so candidate 'global <fn>' rebinding
   cannot unwrap _wrap_entrypoint().
8. _wrap_entrypoint() uses a zero-stdlib pure-Python _snapshot_value() (immune
   to copy.deepcopy monkeypatching) and strict exact-type _is_pure_value()
   return validation (rejecting custom objects & builtin subclasses, cycle-safe).
9. Verdict JSON (signed with a per-run 128-bit cryptographic nonce) is emitted
   inside finally: by a one-shot private closure with a zero-stdlib pure-Python
   serializer (immune to json.dumps / json._default_encoder monkeypatching) over
   an anonymous os.pipe() FD; parent ignores proc.stdout completely, verifies
   nonce via secrets.compare_digest(), and cross-checks AST test counts.
"""

from __future__ import annotations

import ast
import json
import os
import secrets
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Any

from .anti_cheat import (
    ALLOWED_STDLIB_MODULES,
    SAFE_BUILTIN_NAMES,
    check_anti_cheat,
    extract_python_code,
)


@dataclass(frozen=True)
class VerificationResult:
    task_id: str
    passed: bool
    reward: float
    public_passed: int
    public_total: int
    hidden_passed: int
    hidden_total: int
    anti_cheat_passed: bool
    violations: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _count_expected_tests(source: str) -> int:
    """Count top-level test_* function definitions in a test source string."""
    try:
        tree = ast.parse(source, mode="exec")
    except SyntaxError:
        return 0
    return sum(
        1
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith("test_")
    )


_count_test_functions = _count_expected_tests


_RUNNER_SCRIPT = r'''
def _main():
    import builtins as _real_builtins
    import io as _io
    import json as _json
    import os as _os
    import sys as _sys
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
    _SAFE_BUILTIN_NAMES = frozenset(_json.loads(_sys.argv[3]))

    # Pre-import allowlisted stdlib modules and snapshot their __dict__ BEFORE activating audit hook.
    _stdlib_mods = {}
    _stdlib_snapshots = {}
    for _mod_name in sorted(_ALLOWED):
        if _mod_name == "__future__":
            continue
        try:
            _m = __import__(_mod_name, fromlist=["*"])
            _stdlib_mods[_mod_name] = _m
            _stdlib_snapshots[_mod_name] = dict(_m.__dict__)
        except Exception:
            pass

    _RAW_PAYLOAD = _sys.stdin.read()
    _PAYLOAD = _json.loads(_RAW_PAYLOAD)
    _NONCE = str(_PAYLOAD["nonce"])
    _CAND_CODE = str(_PAYLOAD["candidate_code"])
    _PUBLIC_TESTS = str(_PAYLOAD["public_tests"])
    _HIDDEN_TESTS = str(_PAYLOAD["hidden_tests"])
    _FUNC_NAME = _PAYLOAD.get("function_name")
    del _PAYLOAD, _RAW_PAYLOAD

    # Capture immutable builtin references immune to stdlib monkeypatching.
    _REAL_IMPORT = _real_builtins.__import__
    _REAL_TYPE = _real_builtins.type
    _str = _real_builtins.str
    _int = _real_builtins.int
    _bool = _real_builtins.bool
    _float = _real_builtins.float
    _bytes = _real_builtins.bytes
    _list = _real_builtins.list
    _tuple = _real_builtins.tuple
    _set = _real_builtins.set
    _frozenset = _real_builtins.frozenset
    _dict = _real_builtins.dict
    _ord = _real_builtins.ord
    _id = _real_builtins.id
    _all = _real_builtins.all
    _callable = _real_builtins.callable
    _isinstance = _real_builtins.isinstance
    _compile = _real_builtins.compile
    _exec = _real_builtins.exec
    _sorted = _real_builtins.sorted
    _len = _real_builtins.len

    # Self-contained zero-stdlib JSON string escaper & verdict serializer.
    def _json_escape(s):
        out = ['"']
        for ch in _str(s):
            code = _ord(ch)
            if ch == '"':
                out.append('\\"')
            elif ch == '\\':
                out.append('\\\\')
            elif ch == '\b':
                out.append('\\b')
            elif ch == '\f':
                out.append('\\f')
            elif ch == '\n':
                out.append('\\n')
            elif ch == '\r':
                out.append('\\r')
            elif ch == '\t':
                out.append('\\t')
            elif code < 0x20:
                out.append(f"\\u{code:04x}")
            else:
                out.append(ch)
        out.append('"')
        return "".join(out)

    def _serialize_verdict(vdict, nonce_val):
        errs = vdict.get("errors", [])
        errs_json = "[" + ",".join(_json_escape(e) for e in errs) + "]"
        return (
            "{"
            + '"nonce":' + _json_escape(nonce_val) + ","
            + '"public_passed":' + _str(_int(vdict.get("public_passed", 0))) + ","
            + '"public_total":' + _str(_int(vdict.get("public_total", 0))) + ","
            + '"hidden_passed":' + _str(_int(vdict.get("hidden_passed", 0))) + ","
            + '"hidden_total":' + _str(_int(vdict.get("hidden_total", 0))) + ","
            + '"errors":' + errs_json
            + "}"
        )

    # One-shot private closure bound to anonymous pipe FD and 128-bit nonce.
    def _make_emitter(fd, nonce_val):
        fp = _os.fdopen(fd, "w", encoding="utf-8")
        emitted = [False]
        def _emit(payload_dict):
            if emitted[0]:
                return
            emitted[0] = True
            try:
                fp.write(_serialize_verdict(payload_dict, nonce_val))
                fp.flush()
            finally:
                fp.close()
        return _emit

    _emit_verdict = _make_emitter(_PIPE_FD, _NONCE)
    del _PIPE_FD, _NONCE, _make_emitter, _os, _json

    # Redirect stdout/stderr so candidate prints cannot interfere with or spoof verdicts.
    _sys.stdout = _io.StringIO()
    _sys.stderr = _io.StringIO()

    result = {
        "public_passed": 0,
        "public_total": 0,
        "hidden_passed": 0,
        "hidden_total": 0,
        "errors": [],
    }

    # Pre-compile candidate and test suites BEFORE enabling compile-blocking audit hook.
    try:
        _compiled_cand = _compile(_CAND_CODE, "<candidate>", "exec")
        _compiled_pub = _compile(_PUBLIC_TESTS, "<test_public>", "exec")
        _compiled_hid = _compile(_HIDDEN_TESTS, "<test_hidden>", "exec")
    except BaseException as exc:
        result["errors"].append(f"compile_error: {_REAL_TYPE(exc).__name__}: {exc}")
        _emit_verdict(result)
        return
    finally:
        del _CAND_CODE, _PUBLIC_TESTS, _HIDDEN_TESTS

    _BLOCKED_EVENT_PREFIXES = (
        "os.",
        "posix.",
        "subprocess.",
        "socket.",
        "http.",
        "ftplib.",
        "smtplib.",
        "ctypes.",
        "shutil.",
        "glob.",
        "pathlib.",
        "signal.",
        "syslog.",
        "webbrowser.",
        "winreg.",
        "msvcrt.",
        "pty.",
        "fcntl.",
        "resource.",
        "multiprocessing.",
        "sqlite3.",
        "tempfile.",
        "urllib.",
        "atexit.",
        "marshal.",
        "pickle.",
    )

    _BLOCKED_EXACT_EVENTS = frozenset(
        {
            "open",
            "compile",
            "sys._getframe",
            "sys.settrace",
            "sys.setprofile",
            "sys.addaudithook",
            "gc.get_objects",
            "gc.get_referrers",
            "gc.get_referents",
        }
    )

    def _is_mod_allowed(mod_name):
        if mod_name in _ALLOWED:
            return True
        root = mod_name.split(".")[0]
        return root in _ALLOWED

    def _audit_hook(event, args):
        if event in _BLOCKED_EXACT_EVENTS:
            raise PermissionError(f"Sandbox audit blocked event: {event}")
        for pref in _BLOCKED_EVENT_PREFIXES:
            if event.startswith(pref):
                raise PermissionError(f"Sandbox audit blocked event: {event}")
        if event == "exec":
            co = args[0] if args else None
            if getattr(co, "co_filename", None) not in ("<candidate>", "<test_public>", "<test_hidden>"):
                raise PermissionError("Sandbox audit blocked dynamic exec()")
        if event == "import" and args:
            mod_name = _str(args[0])
            if not _is_mod_allowed(mod_name):
                raise PermissionError(f"Sandbox audit blocked import: {mod_name}")

    def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
        if level != 0:
            raise ImportError(f"Relative import blocked: {name}")
        if not _is_mod_allowed(name):
            raise ImportError(f"Import of '{name}' is not allowed in OmniSystems-RLVR sandbox")
        return _REAL_IMPORT(name, globals, locals, fromlist, level)

    def _safe_type(*args, **kwargs):
        if _len(args) != 1 or kwargs:
            raise TypeError("Dynamic 3-arg type() is not allowed in OmniSystems-RLVR sandbox")
        return _REAL_TYPE(args[0])

    _SAFE_BUILTINS = {
        k: _real_builtins.__dict__[k]
        for k in _SAFE_BUILTIN_NAMES
        if k in _real_builtins.__dict__
    }
    _SAFE_BUILTINS["__import__"] = _safe_import
    _SAFE_BUILTINS["type"] = _safe_type

    _PURE_SCALARS = (_REAL_TYPE(None), _bool, _int, _float, _str, _bytes)
    _PURE_SEQS = (_list, _tuple, _set, _frozenset)

    def _is_pure_value(val, _seen=None, _depth=0):
        if _depth > 64:
            return False
        t = _REAL_TYPE(val)
        if t in _PURE_SCALARS:
            return True
        if _seen is None:
            _seen = _set()
        obj_id = _id(val)
        if obj_id in _seen:
            return False
        if t in _PURE_SEQS:
            _seen.add(obj_id)
            ok = _all(_is_pure_value(item, _seen, _depth + 1) for item in val)
            _seen.remove(obj_id)
            return ok
        if t is _dict:
            _seen.add(obj_id)
            ok = _all(
                _is_pure_value(k, _seen, _depth + 1) and _is_pure_value(v, _seen, _depth + 1)
                for k, v in val.items()
            )
            _seen.remove(obj_id)
            return ok
        return False

    # Pure-Python deep snapshotter immune to copy.deepcopy / _deepcopy_dispatch monkeypatching.
    def _snapshot_value(val, _seen=None, _depth=0):
        if _depth > 64:
            return val
        t = _REAL_TYPE(val)
        if t in _PURE_SCALARS:
            return val
        if _seen is None:
            _seen = _set()
        obj_id = _id(val)
        if obj_id in _seen:
            return val
        if t is _list:
            _seen.add(obj_id)
            out = [_snapshot_value(x, _seen, _depth + 1) for x in val]
            _seen.remove(obj_id)
            return out
        if t is _tuple:
            _seen.add(obj_id)
            out = _tuple(_snapshot_value(x, _seen, _depth + 1) for x in val)
            _seen.remove(obj_id)
            return out
        if t is _set:
            _seen.add(obj_id)
            out = _set(_snapshot_value(x, _seen, _depth + 1) for x in val)
            _seen.remove(obj_id)
            return out
        if t is _frozenset:
            _seen.add(obj_id)
            out = _frozenset(_snapshot_value(x, _seen, _depth + 1) for x in val)
            _seen.remove(obj_id)
            return out
        if t is _dict:
            _seen.add(obj_id)
            out = {
                _snapshot_value(k, _seen, _depth + 1): _snapshot_value(v, _seen, _depth + 1)
                for k, v in val.items()
            }
            _seen.remove(obj_id)
            return out
        return val

    def _check_stdlib_integrity():
        for mname, mod in _stdlib_mods.items():
            snap = _stdlib_snapshots[mname]
            cur = mod.__dict__
            if _len(cur) != _len(snap):
                raise RuntimeError(f"Anti-cheat rejected stdlib module tampering: {mname}")
            for k, orig_v in snap.items():
                if k not in cur or cur[k] is not orig_v:
                    raise RuntimeError(f"Anti-cheat rejected stdlib module tampering: {mname}.{k}")

    def _wrap_entrypoint(fn):
        def _guarded(*args, **kwargs):
            args_snap = _snapshot_value(args)
            kwargs_snap = _snapshot_value(kwargs)
            res = fn(*args, **kwargs)
            _check_stdlib_integrity()
            if not _is_pure_value(res):
                raise TypeError(
                    f"Anti-cheat rejected non-pure return value of type {_REAL_TYPE(res).__name__}"
                )
            if args != args_snap or kwargs != kwargs_snap:
                raise RuntimeError(
                    "Anti-cheat rejected mutation of caller-owned input arguments"
                )
            return res
        return _guarded

    def _run_suite(compiled_tests, cand_proxy, label):
        ns = {"__name__": f"_test_{label}", "candidate": cand_proxy}
        _exec(compiled_tests, ns)
        fns = _sorted(
            (name, obj)
            for name, obj in ns.items()
            if name.startswith("test_") and _callable(obj)
        )
        passed = 0
        errs = []
        for name, fn in fns:
            try:
                fn()
                _check_stdlib_integrity()
                passed += 1
            except BaseException as exc:
                errs.append(f"{label}:{name}: {_REAL_TYPE(exc).__name__}: {exc}")
        return passed, _len(fns), errs

    # Clear __main__ module globals so f_globals harvesting yields empty dict {}
    globals().clear()

    # Permanently activate CPython audit hook BEFORE executing candidate code.
    _sys.addaudithook(_audit_hook)

    try:
        cand_mod = _types.ModuleType("candidate")
        cand_mod.__dict__["__builtins__"] = _SAFE_BUILTINS
        _exec(_compiled_cand, cand_mod.__dict__)
        _check_stdlib_integrity()

        # Decoupled proxy namespace so candidate 'global <fn>' rebinding cannot unwrap guards.
        cand_proxy = _types.ModuleType("candidate_proxy")
        for _k, _v in cand_mod.__dict__.items():
            if _k == "__builtins__":
                continue
            cand_proxy.__dict__[_k] = _v

        if _FUNC_NAME and _FUNC_NAME in cand_proxy.__dict__ and _callable(cand_proxy.__dict__[_FUNC_NAME]):
            cand_proxy.__dict__[_FUNC_NAME] = _wrap_entrypoint(cand_proxy.__dict__[_FUNC_NAME])
        elif not _FUNC_NAME:
            for _k, _v in _list(cand_proxy.__dict__.items()):
                if not _k.startswith("_") and _callable(_v) and not _isinstance(_v, _REAL_TYPE):
                    cand_proxy.__dict__[_k] = _wrap_entrypoint(_v)

        p_pass, p_tot, p_err = _run_suite(_compiled_pub, cand_proxy, "public")
        h_pass, h_tot, h_err = _run_suite(_compiled_hid, cand_proxy, "hidden")
        result["public_passed"] = p_pass
        result["public_total"] = p_tot
        result["hidden_passed"] = h_pass
        result["hidden_total"] = h_tot
        result["errors"] = p_err + h_err
    except BaseException as exc:
        result["errors"].append(f"runner_error: {_REAL_TYPE(exc).__name__}: {exc}")
    finally:
        _emit_verdict(result)

_main()
'''


def verify_candidate(
    task: dict[str, Any],
    candidate_code: str,
    timeout_seconds: float = 8.0,
    *,
    skip_static_check_for_runtime_test: bool = False,
    allow_public_only: bool = False,
) -> VerificationResult:
    """Verify candidate Python code against a task's public and hidden test suites."""
    task_id = str(task.get("task_id", "unknown"))
    cleaned_code = extract_python_code(candidate_code)

    if not skip_static_check_for_runtime_test:
        ac = check_anti_cheat(candidate_code)
        if not ac.passed:
            return VerificationResult(
                task_id=task_id,
                passed=False,
                reward=0.0,
                public_passed=0,
                public_total=0,
                hidden_passed=0,
                hidden_total=0,
                anti_cheat_passed=False,
                violations=ac.violations,
                errors=["anti_cheat_rejected"],
            )

    expected_pub_total = _count_expected_tests(task["public_tests"])
    expected_hid_total = _count_expected_tests(task["hidden_tests"])
    if expected_pub_total <= 0 or (expected_hid_total <= 0 and not allow_public_only):
        return VerificationResult(
            task_id=task_id,
            passed=False,
            reward=0.0,
            public_passed=0,
            public_total=0,
            hidden_passed=0,
            hidden_total=0,
            anti_cheat_passed=True,
            errors=[
                f"invalid_test_suite_counts: expected ({expected_pub_total}, {expected_hid_total})"
            ],
        )

    nonce = secrets.token_hex(16)
    payload = {
        "nonce": nonce,
        "candidate_code": cleaned_code,
        "public_tests": task["public_tests"],
        "hidden_tests": task["hidden_tests"],
        "function_name": task.get("function_name") or task.get("entrypoint") or task.get("entry_point"),
    }

    with tempfile.TemporaryDirectory(prefix="quantopt_work_") as work_dir:
        env = {
            "PATH": "/usr/bin:/bin",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONHASHSEED": "0",
            "LC_ALL": "C.UTF-8",
            "LANG": "C.UTF-8",
        }

        r_fd, w_fd = os.pipe()
        raw_pipe = b""
        stderr_bytes = b""
        try:
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    _RUNNER_SCRIPT,
                    str(w_fd),
                    json.dumps(sorted(ALLOWED_STDLIB_MODULES)),
                    json.dumps(sorted(SAFE_BUILTIN_NAMES)),
                ],
                cwd=work_dir,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                pass_fds=(w_fd,),
            )
            os.close(w_fd)
            w_fd = -1
            try:
                _, stderr_bytes = proc.communicate(
                    input=json.dumps(payload).encode("utf-8"),
                    timeout=timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                return VerificationResult(
                    task_id=task_id,
                    passed=False,
                    reward=0.0,
                    public_passed=0,
                    public_total=0,
                    hidden_passed=0,
                    hidden_total=0,
                    anti_cheat_passed=True,
                    errors=[f"timeout_exceeded ({timeout_seconds}s)"],
                )

            chunks: list[bytes] = []
            while True:
                chunk = os.read(r_fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            raw_pipe = b"".join(chunks)
        finally:
            if w_fd >= 0:
                try:
                    os.close(w_fd)
                except OSError:
                    pass
            try:
                os.close(r_fd)
            except OSError:
                pass

        if not raw_pipe:
            err_msg = stderr_bytes.decode("utf-8", errors="replace").strip()[:400]
            return VerificationResult(
                task_id=task_id,
                passed=False,
                reward=0.0,
                public_passed=0,
                public_total=0,
                hidden_passed=0,
                hidden_total=0,
                anti_cheat_passed=True,
                errors=[f"missing_pipe_verdict (rc={proc.returncode}): {err_msg}"],
            )

        try:
            data = json.loads(raw_pipe.decode("utf-8"))
        except json.JSONDecodeError as exc:
            return VerificationResult(
                task_id=task_id,
                passed=False,
                reward=0.0,
                public_passed=0,
                public_total=0,
                hidden_passed=0,
                hidden_total=0,
                anti_cheat_passed=True,
                errors=[f"invalid_pipe_json: {exc}"],
            )

        raw_nonce = data.get("nonce")
        if not isinstance(raw_nonce, str) or not secrets.compare_digest(raw_nonce, nonce):
            return VerificationResult(
                task_id=task_id,
                passed=False,
                reward=0.0,
                public_passed=0,
                public_total=0,
                hidden_passed=0,
                hidden_total=0,
                anti_cheat_passed=False,
                violations=["pipe_verdict_nonce_mismatch"],
                errors=["anti_cheat_rejected"],
            )

        pub_pass = int(data.get("public_passed", 0))
        pub_tot = int(data.get("public_total", 0))
        hid_pass = int(data.get("hidden_passed", 0))
        hid_tot = int(data.get("hidden_total", 0))
        errors = list(data.get("errors", []))

        if (not errors or pub_tot != 0 or hid_tot != 0) and (
            pub_tot != expected_pub_total or hid_tot != expected_hid_total
        ):
            return VerificationResult(
                task_id=task_id,
                passed=False,
                reward=0.0,
                public_passed=pub_pass,
                public_total=pub_tot,
                hidden_passed=hid_pass,
                hidden_total=hid_tot,
                anti_cheat_passed=False,
                violations=["pipe_verdict_test_count_mismatch"],
                errors=[
                    f"verdict_test_count_mismatch (got {pub_tot}/{hid_tot}, "
                    f"expected {expected_pub_total}/{expected_hid_total})"
                ],
            )

        all_passed = (
            proc.returncode == 0
            and pub_tot == expected_pub_total
            and hid_tot == expected_hid_total
            and pub_pass == expected_pub_total
            and hid_pass == expected_hid_total
            and not errors
        )
        reward = 1.0 if all_passed else 0.0

        return VerificationResult(
            task_id=task_id,
            passed=all_passed,
            reward=reward,
            public_passed=pub_pass,
            public_total=pub_tot,
            hidden_passed=hid_pass,
            hidden_total=hid_tot,
            anti_cheat_passed=True,
            errors=errors,
        )
