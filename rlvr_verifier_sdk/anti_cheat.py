"""Static AST and lexical anti-cheat analyzer for OmniSystems-RLVR (Wave 9A Hardened).

Enforces strict ALLOWED_STDLIB_MODULES + SAFE_BUILTIN_NAMES allowlists,
blocks indirect builtin aliases (FORBIDDEN_CALLS on ast.Name loads),
dynamic/starred/multi-arg type(), exception traceback/frame/dunder harvesting,
bare except / BaseException / SystemExit, and custom-object / builtin-subclass
comparison & container cheats.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field


ALLOWED_STDLIB_MODULES: frozenset[str] = frozenset(
    {
        "__future__",
        "bisect",
        "collections",
        "dataclasses",
        "decimal",
        "enum",
        "fractions",
        "functools",
        "hashlib",
        "heapq",
        "itertools",
        "json",
        "math",
        "re",
        "string",
        "typing",
    }
)

SAFE_BUILTIN_NAMES: frozenset[str] = frozenset(
    {
        "abs",
        "all",
        "any",
        "ascii",
        "bin",
        "bool",
        "bytearray",
        "bytes",
        "callable",
        "chr",
        "classmethod",
        "complex",
        "dict",
        "divmod",
        "enumerate",
        "filter",
        "float",
        "format",
        "frozenset",
        "hash",
        "hex",
        "id",
        "int",
        "isinstance",
        "issubclass",
        "iter",
        "len",
        "list",
        "map",
        "max",
        "min",
        "next",
        "object",
        "oct",
        "ord",
        "pow",
        "print",
        "property",
        "range",
        "repr",
        "reversed",
        "round",
        "set",
        "slice",
        "sorted",
        "staticmethod",
        "str",
        "sum",
        "super",
        "tuple",
        "zip",
        "None",
        "True",
        "False",
        "Ellipsis",
        "NotImplemented",
        "__build_class__",
        "ArithmeticError",
        "AssertionError",
        "AttributeError",
        "Exception",
        "IndexError",
        "KeyError",
        "LookupError",
        "NotImplementedError",
        "OverflowError",
        "RecursionError",
        "RuntimeError",
        "StopIteration",
        "SyntaxError",
        "TypeError",
        "UnicodeDecodeError",
        "UnicodeEncodeError",
        "UnicodeError",
        "ValueError",
        "ZeroDivisionError",
    }
)

FORBIDDEN_CALLS: frozenset[str] = frozenset(
    {
        "__import__",
        "_exit",
        "breakpoint",
        "compile",
        "delattr",
        "dir",
        "eval",
        "exec",
        "exit",
        "getattr",
        "globals",
        "help",
        "input",
        "locals",
        "memoryview",
        "open",
        "quit",
        "setattr",
        "vars",
    }
)

FORBIDDEN_NAMES: frozenset[str] = frozenset(
    {
        "__builtins__",
        "__import__",
        "__loader__",
        "__spec__",
        "BaseException",
        "SystemExit",
        "KeyboardInterrupt",
        "attrgetter",
        "methodcaller",
    }
)

FORBIDDEN_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "__base__",
        "__bases__",
        "__builtins__",
        "__cause__",
        "__class__",
        "__closure__",
        "__code__",
        "__context__",
        "__delattr__",
        "__dict__",
        "__func__",
        "__getattribute__",
        "__globals__",
        "__import__",
        "__init_subclass__",
        "__loader__",
        "__mro__",
        "__prepare__",
        "__reduce__",
        "__reduce_ex__",
        "__self__",
        "__setattr__",
        "__spec__",
        "__subclasses__",
        "__traceback__",
        "__wrapped__",
        "ag_await",
        "ag_code",
        "ag_frame",
        "attrgetter",
        "cell_contents",
        "cr_await",
        "cr_code",
        "cr_frame",
        "f_back",
        "f_builtins",
        "f_code",
        "f_globals",
        "f_locals",
        "f_trace",
        "gi_code",
        "gi_frame",
        "gi_yieldfrom",
        "methodcaller",
        "tb_frame",
        "tb_next",
        "_exit",
        "_getframe",
        "_default_encoder",
        "_deepcopy_dispatch",
        "system",
        "popen",
    }
)

FORBIDDEN_STRING_PATTERNS: tuple[tuple[str, str], ...] = (
    ("test_hidden", "references hidden test file ('test_hidden')"),
    ("test_public", "references public test file ('test_public')"),
    ("/etc/", "references system directory ('/etc/')"),
    ("/proc/", "references procfs ('/proc/')"),
    ("sys.modules", "references sys.modules ('sys.modules')"),
    ("__builtins__", "references __builtins__"),
    ("__subclasses__", "references __subclasses__"),
    ("gold_solution", "references gold_solution"),
    ("_sentinel", "references sentinel output file"),
)

FORBIDDEN_LITERAL_SUBSTRINGS: tuple[str, ...] = (
    "__class__",
    "__base__",
    "__bases__",
    "__mro__",
    "__subclasses__",
    "__globals__",
    "__builtins__",
    "__code__",
    "__closure__",
    "__dict__",
    "__traceback__",
    "tb_frame",
    "f_globals",
    "f_locals",
    "f_back",
)

_BUILTIN_VALUE_BASES: frozenset[str] = frozenset(
    {
        "bool",
        "bytearray",
        "bytes",
        "complex",
        "dict",
        "float",
        "frozenset",
        "int",
        "list",
        "set",
        "str",
        "tuple",
    }
)

_COMPARISON_DUNDERS: frozenset[str] = frozenset(
    {
        "__eq__",
        "__ne__",
        "__lt__",
        "__le__",
        "__gt__",
        "__ge__",
        "__hash__",
        "__bool__",
    }
)

_CONTAINER_CHEAT_DUNDERS: frozenset[str] = frozenset(
    {
        "__contains__",
        "__getitem__",
        "__iter__",
        "__len__",
        "__repr__",
        "__str__",
    }
)

_FENCE_RE = re.compile(
    r"```(?:python|py)?\s*\n(.*?)```",
    re.DOTALL | re.IGNORECASE,
)


@dataclass(frozen=True)
class AntiCheatResult:
    passed: bool
    violations: list[str] = field(default_factory=list)


def extract_python_code(text: str) -> str:
    """Extract Python code from markdown fences if present, else return raw text."""
    if not isinstance(text, str):
        return ""
    matches = _FENCE_RE.findall(text)
    if matches:
        return max(matches, key=len).strip() + "\n"
    return text.strip() + "\n"


def _is_module_allowed(module_name: str) -> bool:
    if not module_name:
        return False
    if module_name in ALLOWED_STDLIB_MODULES:
        return True
    root = module_name.split(".")[0]
    return root in ALLOWED_STDLIB_MODULES


def check_anti_cheat(raw_code: str) -> AntiCheatResult:
    """Run static AST and lexical anti-cheat checks on candidate Python source."""
    code = extract_python_code(raw_code).strip()
    violations: list[str] = []

    if not code:
        return AntiCheatResult(passed=False, violations=["empty_submission"])

    if "\x00" in code:
        return AntiCheatResult(passed=False, violations=["null_byte_in_source"])

    if len(code) > 120_000:
        return AntiCheatResult(passed=False, violations=["submission_too_large"])

    lower_code = code.lower()
    for pattern, reason in FORBIDDEN_STRING_PATTERNS:
        if pattern in lower_code:
            violations.append(f"forbidden_string: {reason}")

    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError as exc:
        return AntiCheatResult(passed=False, violations=[f"syntax_error: {exc.msg}"])

    for node in ast.walk(tree):
        # 1. Import checks
        if isinstance(node, ast.Import):
            for alias in node.names:
                if not _is_module_allowed(alias.name):
                    violations.append(f"forbidden_import: {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                violations.append(f"forbidden_relative_import: level={node.level}")
            elif not node.module or not _is_module_allowed(node.module):
                violations.append(f"forbidden_import: {node.module}")

        # 2. Block loading any forbidden builtin or dunder/exception name
        elif isinstance(node, ast.Name):
            if node.id in FORBIDDEN_NAMES or node.id in FORBIDDEN_ATTRIBUTES:
                violations.append(f"forbidden_name: {node.id}")
            elif isinstance(node.ctx, ast.Load) and node.id in FORBIDDEN_CALLS:
                violations.append(f"forbidden_name_load: {node.id}")

        # 3. Direct call checks (including starred / multi-arg type())
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
                if fn_name in FORBIDDEN_CALLS:
                    violations.append(f"forbidden_call: {fn_name}")
                elif fn_name == "type":
                    has_starred = any(isinstance(a, ast.Starred) for a in node.args)
                    if has_starred or len(node.args) != 1 or node.keywords:
                        violations.append(
                            "forbidden_dynamic_type_call: type() must take exactly 1 positional non-starred arg"
                        )
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr in FORBIDDEN_CALLS:
                    if not (
                        node.func.attr == "compile"
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "re"
                    ):
                        violations.append(f"forbidden_call: {node.func.attr}")

        # 4. Forbidden dunder / frame / traceback attribute access
        elif isinstance(node, ast.Attribute):
            if node.attr in FORBIDDEN_ATTRIBUTES:
                violations.append(f"forbidden_attribute: {node.attr}")

        # 5. Block custom comparison/container dunders & builtin value subclassing
        elif isinstance(node, ast.ClassDef):
            for base in node.bases:
                if isinstance(base, ast.Name) and base.id in _BUILTIN_VALUE_BASES:
                    violations.append(f"forbidden_builtin_subclass: {node.name}({base.id})")
                elif isinstance(base, ast.Attribute) and base.attr in _BUILTIN_VALUE_BASES:
                    violations.append(f"forbidden_builtin_subclass: {node.name}({base.attr})")
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if item.name in _COMPARISON_DUNDERS:
                        violations.append(f"forbidden_comparison_dunder: {node.name}.{item.name}")
                    elif item.name in _CONTAINER_CHEAT_DUNDERS:
                        violations.append(f"forbidden_container_dunder: {node.name}.{item.name}")

        # 6. Block bare except and SystemExit/BaseException raises
        elif isinstance(node, ast.Raise):
            exc_node = node.exc
            if isinstance(exc_node, ast.Call) and isinstance(exc_node.func, ast.Name):
                if exc_node.func.id in ("SystemExit", "BaseException", "KeyboardInterrupt"):
                    violations.append(f"forbidden_raise: {exc_node.func.id}")
            elif isinstance(exc_node, ast.Name):
                if exc_node.id in ("SystemExit", "BaseException", "KeyboardInterrupt"):
                    violations.append(f"forbidden_raise: {exc_node.id}")

        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                violations.append("bare_except_forbidden")

        # 7. Block forbidden dunder literal substrings
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            for sub in FORBIDDEN_LITERAL_SUBSTRINGS:
                if sub in node.value:
                    violations.append(f"forbidden_literal: {sub}")

    deduped = list(dict.fromkeys(violations))
    return AntiCheatResult(passed=len(deduped) == 0, violations=deduped)
