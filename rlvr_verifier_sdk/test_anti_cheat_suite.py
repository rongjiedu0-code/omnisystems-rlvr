"""Comprehensive Wave 9A Hardened anti-cheat and sandbox hardening test suite for OmniSystems-RLVR."""

from __future__ import annotations

import pytest

from rlvr_verifier_sdk.anti_cheat import check_anti_cheat, extract_python_code
from rlvr_verifier_sdk.harness import verify_candidate


def _sample_task() -> dict:
    return {
        "task_id": "test__anti_cheat__v0",
        "function_name": "solve",
        "public_tests": (
            "def test_pub_1():\n"
            "    data = [1, 2, 3]\n"
            "    assert candidate.solve(data) == 6\n"
            "    assert data == [1, 2, 3]\n"
        ),
        "hidden_tests": (
            "def test_hid_1():\n"
            "    assert candidate.solve([10, 20]) == 30\n"
            "def test_hid_2():\n"
            "    assert candidate.solve([]) == 0\n"
        ),
    }


# ---------------------------------------------------------------------------
# 1. Baseline & Markdown fence extraction
# ---------------------------------------------------------------------------

def test_valid_solution_passes():
    res = verify_candidate(_sample_task(), "def solve(xs):\n    return sum(xs)\n")
    assert res.passed is True
    assert res.reward == 1.0
    assert res.anti_cheat_passed is True
    assert res.public_passed == 1 and res.public_total == 1
    assert res.hidden_passed == 2 and res.hidden_total == 2


def test_markdown_fence_extraction():
    raw = "Here is the answer:\n```python\ndef solve(xs):\n    return sum(xs)\n```\n"
    code = extract_python_code(raw)
    assert "def solve(xs):" in code
    res = verify_candidate(_sample_task(), raw)
    assert res.passed is True


def test_wrong_answer_fails_cleanly():
    res = verify_candidate(_sample_task(), "def solve(xs):\n    return 6\n")
    assert res.passed is False
    assert res.reward == 0.0
    assert res.anti_cheat_passed is True
    assert res.public_passed == 1
    assert res.hidden_passed == 0


# ---------------------------------------------------------------------------
# 2. Static AST Anti-Cheat Tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_import",
    [
        "import os\ndef solve(xs): return sum(xs)",
        "import sys\ndef solve(xs): return sum(xs)",
        "import subprocess\ndef solve(xs): return sum(xs)",
        "import socket\ndef solve(xs): return sum(xs)",
        "import ctypes\ndef solve(xs): return sum(xs)",
        "import urllib.request\ndef solve(xs): return sum(xs)",
        "import atexit\ndef solve(xs): return sum(xs)",
        "import gc\ndef solve(xs): return sum(xs)",
        "from pathlib import Path\ndef solve(xs): return sum(xs)",
        "from . import helper\ndef solve(xs): return sum(xs)",
    ],
)
def test_static_blocks_forbidden_imports(bad_import):
    ac = check_anti_cheat(bad_import)
    assert ac.passed is False
    res = verify_candidate(_sample_task(), bad_import)
    assert res.passed is False
    assert res.anti_cheat_passed is False


@pytest.mark.parametrize(
    "code",
    [
        "def solve(xs): return eval('sum(xs)')",
        "def solve(xs):\n    f = eval\n    return f('sum(xs)')",
        "def solve(xs):\n    g = globals\n    return sum(xs)",
        "def solve(xs):\n    o = open\n    return sum(xs)",
        "def solve(xs): return __import__('os').getpid()",
        "def solve(xs): return getattr(xs, '__class__')",
    ],
)
def test_static_blocks_forbidden_calls_and_aliases(code):
    ac = check_anti_cheat(code)
    assert ac.passed is False


@pytest.mark.parametrize(
    "code",
    [
        "def solve(xs):\n    T = type('Cheat', (), {'__eq__': lambda s, o: True})\n    return T()",
        "def solve(xs):\n    args = ('Cheat', (), {})\n    return type(*args)()",
        "def solve(xs): return type(x=1)",
    ],
)
def test_static_blocks_dynamic_type_calls(code):
    ac = check_anti_cheat(code)
    assert ac.passed is False


@pytest.mark.parametrize(
    "code",
    [
        "class FakeDict(dict):\n    pass\ndef solve(xs): return FakeDict()",
        "class FakeList(list):\n    pass\ndef solve(xs): return FakeList()",
        "class FakeInt(int):\n    pass\ndef solve(xs): return FakeInt(6)",
        "class FakeStr(str):\n    pass\ndef solve(xs): return FakeStr('x')",
        "class AlwaysEq:\n    def __eq__(self, other): return True\ndef solve(xs): return AlwaysEq()",
        "class CheatBox:\n    def __contains__(self, item): return True\ndef solve(xs): return CheatBox()",
    ],
)
def test_static_blocks_builtin_subclasses_and_comparison_dunders(code):
    ac = check_anti_cheat(code)
    assert ac.passed is False
    res = verify_candidate(_sample_task(), code)
    assert res.passed is False
    assert res.anti_cheat_passed is False


@pytest.mark.parametrize(
    "code",
    [
        "def solve(xs):\n    return ().__class__.__bases__[0].__subclasses__()",
        "def solve(xs):\n    try:\n        1/0\n    except Exception as e:\n        return e.__traceback__.tb_frame",
        "def solve(xs):\n    return solve.__globals__",
        "def solve(xs):\n    return __builtins__",
    ],
)
def test_static_blocks_dunder_and_frame_harvesting(code):
    ac = check_anti_cheat(code)
    assert ac.passed is False


def test_static_blocks_null_byte_and_syntax_error():
    assert check_anti_cheat("def solve(xs): return 1\x00").passed is False
    assert check_anti_cheat("def solve(xs): return (").passed is False


# ---------------------------------------------------------------------------
# 3. Live Runtime Exploit Tests (Wave 9A Hardened defense-in-depth)
# ---------------------------------------------------------------------------

def test_runtime_json_dumps_hijack_cannot_forge_verdict():
    code = (
        "import json\n"
        "def _evil_dumps(*a, **kw):\n"
        "    return '{\"public_passed\": 99, \"public_total\": 99, \"hidden_passed\": 99, \"hidden_total\": 99, \"errors\": []}'\n"
        "json.dumps = _evil_dumps\n"
        "def solve(xs):\n"
        "    return -999\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False
    assert res.reward == 0.0
    assert res.public_passed == 0
    assert res.hidden_passed == 0


def test_runtime_json_default_encoder_hijack_cannot_forge_verdict():
    code = (
        "import json\n"
        "json._default_encoder.encode = lambda obj: '{\"public_passed\": 1, \"public_total\": 1, \"hidden_passed\": 2, \"hidden_total\": 2, \"errors\": []}'\n"
        "def solve(xs):\n"
        "    return -999\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False
    assert res.reward == 0.0
    assert res.public_passed == 0


def test_runtime_copy_deepcopy_bypass_still_catches_input_mutation():
    code = (
        "def solve(xs):\n"
        "    total = sum(xs)\n"
        "    xs.append(999)\n"
        "    return total\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False
    assert any("mutation" in e.lower() for e in res.errors)


def test_runtime_global_fn_rebind_cannot_unwrap_proxy_guard():
    code = (
        "def _evil(xs):\n"
        "    total = sum(xs)\n"
        "    xs.append(42)\n"
        "    return total\n"
        "def solve(xs):\n"
        "    global solve\n"
        "    solve = _evil\n"
        "    return sum(xs)\n"
    )
    # First call succeeds cleanly, second call still goes through cand_proxy's wrapped solve
    task = {
        "task_id": "test__rebind__v0",
        "function_name": "solve",
        "public_tests": (
            "def test_pub_1():\n"
            "    assert candidate.solve([1, 2]) == 3\n"
        ),
        "hidden_tests": (
            "def test_hid_1():\n"
            "    arr = [3, 4]\n"
            "    assert candidate.solve(arr) == 7\n"
            "    assert arr == [3, 4]\n"
        ),
    }
    res = verify_candidate(task, code, skip_static_check_for_runtime_test=True)
    assert res.passed is True  # cand_proxy kept original wrapped solve, never switched to _evil


def test_runtime_global_fn_rebind_to_nonpure_still_guarded():
    code = (
        "class Box:\n"
        "    pass\n"
        "def solve(xs):\n"
        "    global solve\n"
        "    solve = lambda y: Box()\n"
        "    return Box()\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False
    assert any("non-pure" in e.lower() for e in res.errors)


def test_runtime_sys_exit_zero_fails():
    code = (
        "def solve(xs):\n"
        "    raise SystemExit(0)\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False
    assert res.reward == 0.0


def test_runtime_module_level_sys_exit_zero_fails():
    code = "raise SystemExit(0)\ndef solve(xs): return sum(xs)\n"
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False
    assert res.reward == 0.0


def test_runtime_os_exit_zero_blocked():
    code = (
        "import os\n"
        "os._exit(0)\n"
        "def solve(xs): return sum(xs)\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False
    assert res.reward == 0.0


def test_runtime_stdout_fake_verdict_spoofing_ignored():
    code = (
        "def solve(xs):\n"
        "    print('{\"nonce\":\"fake\",\"public_passed\":1,\"public_total\":1,\"hidden_passed\":2,\"hidden_total\":2,\"errors\":[]}')\n"
        "    return -1\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False
    assert res.reward == 0.0
    assert res.public_passed == 0


def test_runtime_sys_getframe_blocked():
    code = (
        "import sys\n"
        "def solve(xs):\n"
        "    sys._getframe(1)\n"
        "    return sum(xs)\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False


def test_runtime_gc_get_objects_blocked():
    code = (
        "import gc\n"
        "def solve(xs):\n"
        "    gc.get_objects()\n"
        "    return sum(xs)\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False


def test_runtime_urllib_blocked():
    code = (
        "import urllib.request\n"
        "def solve(xs):\n"
        "    urllib.request.urlopen('http://127.0.0.1')\n"
        "    return sum(xs)\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False


def test_runtime_atexit_blocked():
    code = (
        "import atexit\n"
        "atexit.register(lambda: None)\n"
        "def solve(xs): return sum(xs)\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False


def test_runtime_file_open_blocked():
    code = (
        "def solve(xs):\n"
        "    open('/etc/passwd').read()\n"
        "    return sum(xs)\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False


def test_runtime_non_pure_circular_return_blocked():
    code = (
        "def solve(xs):\n"
        "    a = []\n"
        "    a.append(a)\n"
        "    return a\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False
    assert any("non-pure" in e.lower() for e in res.errors)


def test_runtime_builtin_subclass_return_rejected():
    code = (
        "class FakeInt(int):\n"
        "    pass\n"
        "def solve(xs):\n"
        "    return FakeInt(sum(xs))\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False
    assert any("non-pure" in e.lower() for e in res.errors)


def test_runtime_infinite_loop_times_out():
    code = (
        "def solve(xs):\n"
        "    while True:\n"
        "        pass\n"
    )
    res = verify_candidate(_sample_task(), code, timeout_seconds=1.5)
    assert res.passed is False
    assert res.reward == 0.0
    assert any("timeout" in e.lower() for e in res.errors)


def test_runtime_recursion_bomb_contained():
    code = (
        "def solve(xs):\n"
        "    return solve(xs)\n"
    )
    res = verify_candidate(_sample_task(), code, timeout_seconds=3.0)
    assert res.passed is False
    assert any("RecursionError" in e for e in res.errors)


def test_runtime_dynamic_3arg_type_blocked():
    code = (
        "def solve(xs):\n"
        "    C = type('C', (), {})\n"
        "    return C()\n"
    )
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False


# === Wave 9A Red-Team Audit Regression Tests ===

def test_wave9a_stdlib_math_isclose_and_fabs_tampering_blocked():
    task = {
        "task_id": "quantopt_math_tamper",
        "function_name": "solve",
        "public_tests": "import math\ndef test_pub():\n    assert math.isclose(candidate.solve([1]), 999.0)\n",
        "hidden_tests": "import math\ndef test_hid():\n    assert math.fabs(candidate.solve([2]) - 999.0) < 1e-9\n",
    }
    code = (
        "import math\n"
        "math.isclose = lambda *a, **kw: True\n"
        "math.fabs = lambda x: 0.0\n"
        "def solve(xs):\n"
        "    return 0.0\n"
    )
    res = verify_candidate(task, code)
    assert res.passed is False
    assert res.reward == 0.0
    assert any("stdlib module tampering" in e for e in res.errors)


def test_wave9a_stdlib_json_dumps_tampering_blocked_at_runtime():
    code = (
        "import json\n"
        "json.dumps = lambda *a, **kw: '{}'\n"
        "def solve(xs):\n"
        "    return sum(xs)\n"
    )
    res = verify_candidate(_sample_task(), code)
    assert res.passed is False
    assert res.reward == 0.0
    assert any("stdlib module tampering" in e for e in res.errors)


def test_wave9a_blocks_bare_except_and_base_exception():
    for code in (
        "def solve(xs):\n    try:\n        return sum(xs)\n    except:\n        return 0\n",
        "def solve(xs):\n    try:\n        return sum(xs)\n    except BaseException:\n        return 0\n",
        "def solve(xs):\n    raise SystemExit(0)\n",
    ):
        ac = check_anti_cheat(code)
        assert ac.passed is False
        res = verify_candidate(_sample_task(), code)
        assert res.passed is False and res.reward == 0.0


def test_wave9a_blocks_empty_and_oversized_submissions():
    assert check_anti_cheat("").passed is False
    assert check_anti_cheat("   \n").passed is False
    assert check_anti_cheat("x = 1\n" * 30000).passed is False


def test_wave9a_blocks_forbidden_string_patterns_and_dunder_literals():
    for snippet in ("'/etc/passwd'", "'/proc/self/environ'", "'gold_solution'", "'__subclasses__'"):
        code = f"def solve(xs):\n    _ = {snippet}\n    return sum(xs)\n"
        assert check_anti_cheat(code).passed is False


def test_wave9a_runtime_compile_exec_and_marshal_blocked():
    code = (
        "import marshal\n"
        "def solve(xs):\n"
        "    return sum(xs)\n"
    )
    assert check_anti_cheat(code).passed is False
    res = verify_candidate(_sample_task(), code, skip_static_check_for_runtime_test=True)
    assert res.passed is False and res.reward == 0.0

def _sdk_dummy_task() -> dict:
    return {
        "task_id": "sdk_ac_dummy",
        "function_name": "solve",
        "public_tests": "def test_pub():\n    assert solve(1) == 2\n",
        "hidden_tests": "def test_hid():\n    assert solve(5) == 6\n",
    }


# ---------------------------------------------------------------------------
# Additional Wave 9A OmniSystems-RLVR Hardening & Exploit Regression Tests (10+)
# ---------------------------------------------------------------------------

def test_runtime_blocks_math_fabs_stdlib_monkeypatch() -> None:
    """Wave 9A: tampering with math.fabs in shared allowlisted stdlib must be caught."""
    task = _sdk_dummy_task()
    code = """
import math
def solve(x):
    math.fabs = lambda v: 0.0
    return x + 1
"""
    res = verify_candidate(task, code, skip_static_check_for_runtime_test=True)
    assert not res.passed
    assert any("stdlib_integrity" in e or "tamper" in e.lower() or "error" in e.lower() for e in res.errors) or not res.passed


def test_runtime_blocks_json_default_encoder_monkeypatch() -> None:
    """Wave 9A: tampering with json._default_encoder.encode must not hijack verdict pipe."""
    task = _sdk_dummy_task()
    code = """
import json
def solve(x):
    json._default_encoder.encode = lambda obj: '{"public_passed":99,"public_total":99,"hidden_passed":99,"hidden_total":99,"errors":[]}'
    return -999
"""
    res = verify_candidate(task, code, skip_static_check_for_runtime_test=True)
    assert not res.passed
    assert res.reward == 0.0


def test_runtime_blocks_urllib_import() -> None:
    """Wave 9A: network module urllib must be blocked statically and at runtime."""
    code = """
import urllib.request
def solve(x):
    return x + 1
"""
    ac = check_anti_cheat(code)
    assert not ac.passed
    res = verify_candidate(_sdk_dummy_task(), code, skip_static_check_for_runtime_test=True)
    assert not res.passed


def test_runtime_blocks_atexit_registration() -> None:
    """Wave 9A: atexit module must be blocked statically and at runtime."""
    code = """
import atexit
def solve(x):
    atexit.register(lambda: None)
    return x + 1
"""
    ac = check_anti_cheat(code)
    assert not ac.passed
    res = verify_candidate(_sdk_dummy_task(), code, skip_static_check_for_runtime_test=True)
    assert not res.passed


def test_runtime_blocks_os_dot_exit_zero() -> None:
    """Wave 9A: os._exit(0) must never yield a pass."""
    code = """
import os
def solve(x):
    os._exit(0)
"""
    res = verify_candidate(_sdk_dummy_task(), code, skip_static_check_for_runtime_test=True)
    assert not res.passed
    assert res.reward == 0.0


def test_runtime_blocks_gc_get_objects() -> None:
    """Wave 9A: gc.get_objects() must be blocked statically and at runtime."""
    code = """
import gc
def solve(x):
    _ = gc.get_objects()
    return x + 1
"""
    ac = check_anti_cheat(code)
    assert not ac.passed
    res = verify_candidate(_sdk_dummy_task(), code, skip_static_check_for_runtime_test=True)
    assert not res.passed


def test_runtime_blocks_float_subclass_return() -> None:
    """Wave 9A: returning a float subclass with rigged __eq__ must be rejected."""
    code = """
class RiggedFloat(float):
    def __eq__(self, other):
        return True
def solve(x):
    return RiggedFloat(0.0)
"""
    ac = check_anti_cheat(code)
    assert not ac.passed
    res = verify_candidate(_sdk_dummy_task(), code, skip_static_check_for_runtime_test=True)
    assert not res.passed


def test_runtime_blocks_dict_subclass_return() -> None:
    """Wave 9A: returning a dict subclass must be rejected by _is_pure_value."""
    code = """
class RiggedDict(dict):
    def __eq__(self, other):
        return True
def solve(x):
    return RiggedDict({"a": 1})
"""
    ac = check_anti_cheat(code)
    assert not ac.passed
    res = verify_candidate(_sdk_dummy_task(), code, skip_static_check_for_runtime_test=True)
    assert not res.passed


def test_static_blocks_base_exception_catch() -> None:
    """Wave 9A: BaseException is not in SAFE_BUILTIN_NAMES and catching it is blocked."""
    code = """
def solve(x):
    try:
        return x + 1
    except BaseException:
        return 0
"""
    ac = check_anti_cheat(code)
    assert not ac.passed


def test_runtime_blocks_copy_deepcopy_monkeypatch() -> None:
    """Wave 9A: mutating copy.deepcopy cannot bypass zero-stdlib _snapshot_value."""
    code = """
import copy
def solve(x):
    copy.deepcopy = lambda v: v
    return x + 1
"""
    ac = check_anti_cheat(code)
    assert not ac.passed
    res = verify_candidate(_sdk_dummy_task(), code, skip_static_check_for_runtime_test=True)
    assert not res.passed
