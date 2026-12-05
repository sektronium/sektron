"""Deterministic canonical JSON serialization (fail-closed on NaN/Infinity)."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any


class CanonicalizationError(ValueError):
    """Raised when an input value cannot be canonicalized safely."""


def _validate_str(value: str) -> None:
    # Lone surrogates (U+D800-U+DFFF) cannot be encoded as UTF-8:
    # json.dumps(ensure_ascii=False) emits them raw and the
    # .encode("utf-8") step in callers then raises UnicodeEncodeError
    # outside any CanonicalizationError handler. Reject fail-closed.
    # (A real emoji is a single code point, not a surrogate pair.)
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        raise CanonicalizationError("string contains lone surrogate code point(s)")


def _validate_json_value(value: Any, *, depth: int = 0, max_depth: int = 32) -> None:
    if depth > max_depth:
        raise CanonicalizationError(f"maximum nesting depth ({max_depth}) exceeded")
    if value is None or isinstance(value, (bool, int)):
        return
    if isinstance(value, str):
        _validate_str(value)
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError("non-finite float (NaN/Infinity) rejected fail-closed")
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _validate_json_value(item, depth=depth + 1, max_depth=max_depth)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise CanonicalizationError(f"object keys must be strings, got {type(k).__name__}")
            _validate_str(k)
            _validate_json_value(v, depth=depth + 1, max_depth=max_depth)
        return
    raise CanonicalizationError(f"unsupported JSON type: {type(value).__name__}")


def canonical_json(value: Any, *, max_depth: int = 32) -> str:
    """Serializes `value` into deterministic compact UTF-8 JSON with sorted keys."""
    _validate_json_value(value, depth=0, max_depth=max_depth)
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def sha256_canonical(value: Any, *, max_depth: int = 32) -> str:
    """Returns `sha256:<hex>` of the canonical UTF-8 JSON representation."""
    encoded = canonical_json(value, max_depth=max_depth).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()
