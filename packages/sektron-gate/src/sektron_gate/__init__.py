"""sektron-gate: Zero-dependency, fail-closed tool policy engine."""

from .canonical import CanonicalizationError, canonical_json, sha256_canonical
from .policy import (
    APPROVAL_SMUGGLE_KEY,
    ArgConstraint,
    Decision,
    GateEngine,
    Policy,
    ReasonCode,
    ToolDriftResult,
    verify_tools_list,
)

__all__ = [
    "APPROVAL_SMUGGLE_KEY",
    "ArgConstraint",
    "CanonicalizationError",
    "Decision",
    "GateEngine",
    "Policy",
    "ReasonCode",
    "ToolDriftResult",
    "canonical_json",
    "sha256_canonical",
    "verify_tools_list",
]
