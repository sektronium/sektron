"""sektron-gate: Zero-dependency, fail-closed tool policy engine."""

from .canonical import CanonicalizationError, canonical_json, sha256_canonical
from .policy import (
    APPROVAL_SMUGGLE_KEY,
    ArgConstraint,
    Decision,
    DefinitionChangedError,
    GateEngine,
    Policy,
    ReasonCode,
    ToolDriftResult,
    ToolPinGuard,
    definition_digest,
    verify_tools_list,
)

__all__ = [
    "APPROVAL_SMUGGLE_KEY",
    "ArgConstraint",
    "CanonicalizationError",
    "Decision",
    "DefinitionChangedError",
    "GateEngine",
    "Policy",
    "ReasonCode",
    "ToolDriftResult",
    "ToolPinGuard",
    "canonical_json",
    "definition_digest",
    "sha256_canonical",
    "verify_tools_list",
]
