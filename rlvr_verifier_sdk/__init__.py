"""OmniSystems-RLVR Wave 9A Hardened Verifier SDK."""

from .anti_cheat import (
    ALLOWED_STDLIB_MODULES,
    SAFE_BUILTIN_NAMES,
    AntiCheatResult,
    check_anti_cheat,
    extract_python_code,
)
from .harness import VerificationResult, verify_candidate

__version__ = "1.0.0"
__all__ = [
    "ALLOWED_STDLIB_MODULES",
    "SAFE_BUILTIN_NAMES",
    "AntiCheatResult",
    "VerificationResult",
    "check_anti_cheat",
    "extract_python_code",
    "verify_candidate",
]
