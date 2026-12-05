"""Fail-closed 5-stage policy engine and monotone lattice composition."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Mapping

from .canonical import CanonicalizationError, canonical_json, sha256_canonical

APPROVAL_SMUGGLE_KEY = "_sektron_approval"
MAX_REGEX_INPUT_LEN = 4096


def _compile_pattern(pattern: str) -> "re.Pattern[str]":
    """Compiles a regex pattern, raising ValueError (not re.error) on failure."""
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex pattern {pattern!r}: {exc}") from exc


_ASCII_ALL = frozenset(range(128))
_ASCII_DIGITS = frozenset(range(ord("0"), ord("9") + 1))
_ASCII_WORD = frozenset(
    list(range(ord("0"), ord("9") + 1))
    + list(range(ord("A"), ord("Z") + 1))
    + list(range(ord("a"), ord("z") + 1))
    + [ord("_")]
)
_ASCII_SPACE = frozenset(ord(c) for c in " \t\n\r\f\v")
_NON_ASCII_ALL = frozenset({"space", "digit", "word_other", "other"})


@dataclass(frozen=True)
class _CharSet:
    ascii_chars: frozenset[int]
    non_ascii: frozenset[str] = frozenset()

    @staticmethod
    def empty() -> "_CharSet":
        return _CharSet(frozenset(), frozenset())

    @staticmethod
    def any_char(dotall: bool = True) -> "_CharSet":
        chars = _ASCII_ALL if dotall else (_ASCII_ALL - frozenset({ord("\n")}))
        return _CharSet(chars, _NON_ASCII_ALL)

    @staticmethod
    def from_char(ch: str, ignorecase: bool = False) -> "_CharSet":
        o = ord(ch)
        if o < 128:
            if ignorecase and ch.isalpha():
                return _CharSet(frozenset({ord(ch.lower()), ord(ch.upper())}), frozenset())
            return _CharSet(frozenset({o}), frozenset())
        return _CharSet(frozenset(), _NON_ASCII_ALL)

    @staticmethod
    def from_escape(code: str, ignorecase: bool = False) -> "_CharSet":
        if code == "d":
            return _CharSet(_ASCII_DIGITS, frozenset({"digit"}))
        if code == "D":
            return _CharSet(_ASCII_ALL - _ASCII_DIGITS, _NON_ASCII_ALL - frozenset({"digit"}))
        if code == "w":
            return _CharSet(_ASCII_WORD, frozenset({"digit", "word_other"}))
        if code == "W":
            return _CharSet(_ASCII_ALL - _ASCII_WORD, _NON_ASCII_ALL - frozenset({"digit", "word_other"}))
        if code == "s":
            return _CharSet(_ASCII_SPACE, frozenset({"space"}))
        if code == "S":
            return _CharSet(_ASCII_ALL - _ASCII_SPACE, _NON_ASCII_ALL - frozenset({"space"}))
        simple = {"t": "\t", "n": "\n", "r": "\r", "f": "\f", "v": "\v", "a": "\a"}
        if code in simple:
            return _CharSet.from_char(simple[code], ignorecase)
        if code in "xXuUN":
            return _CharSet.any_char(True)
        return _CharSet.from_char(code, ignorecase)

    def is_empty(self) -> bool:
        return not self.ascii_chars and not self.non_ascii

    def union(self, other: "_CharSet") -> "_CharSet":
        return _CharSet(self.ascii_chars | other.ascii_chars, self.non_ascii | other.non_ascii)

    def overlaps(self, other: "_CharSet") -> bool:
        return bool((self.ascii_chars & other.ascii_chars) or (self.non_ascii & other.non_ascii))


def _parse_char_class(pat: str, start: int, ignorecase: bool) -> tuple[_CharSet, int]:
    n = len(pat)
    i = start + 1
    negated = False
    if i < n and pat[i] == "^":
        negated = True
        i += 1
    chars: set[int] = set()
    non_ascii: set[str] = set()
    first = True
    prev_char: int | None = None

    while i < n and (pat[i] != "]" or first):
        first = False
        c = pat[i]
        if c == "-" and prev_char is not None and i + 1 < n and pat[i + 1] != "]":
            i += 1
            if pat[i] == "\\" and i + 1 < n:
                cs = _CharSet.from_escape(pat[i + 1], ignorecase=False)
                i += 2
                if len(cs.ascii_chars) == 1 and not cs.non_ascii:
                    end_ord = next(iter(cs.ascii_chars))
                    lo, hi = min(prev_char, end_ord), max(prev_char, end_ord)
                    chars.update(range(lo, hi + 1))
                else:
                    chars.update(cs.ascii_chars)
                    non_ascii.update(cs.non_ascii)
                prev_char = None
                continue
            end_ord = ord(pat[i])
            i += 1
            if end_ord < 128:
                lo, hi = min(prev_char, end_ord), max(prev_char, end_ord)
                chars.update(range(lo, hi + 1))
            else:
                non_ascii.update(_NON_ASCII_ALL)
            prev_char = None
            continue

        if c == "\\" and i + 1 < n:
            cs = _CharSet.from_escape(pat[i + 1], ignorecase=False)
            i += 2
            chars.update(cs.ascii_chars)
            non_ascii.update(cs.non_ascii)
            prev_char = next(iter(cs.ascii_chars)) if (len(cs.ascii_chars) == 1 and not cs.non_ascii) else None
            continue

        o = ord(c)
        if o < 128:
            chars.add(o)
            prev_char = o
        else:
            non_ascii.update(_NON_ASCII_ALL)
            prev_char = None
        i += 1

    if i < n and pat[i] == "]":
        i += 1

    if ignorecase:
        extra = set()
        for o in chars:
            ch = chr(o)
            if ch.isalpha():
                extra.add(ord(ch.lower()))
                extra.add(ord(ch.upper()))
        chars.update(extra)

    if negated:
        return _CharSet(_ASCII_ALL - frozenset(chars), _NON_ASCII_ALL - frozenset(non_ascii)), i
    return _CharSet(frozenset(chars), frozenset(non_ascii)), i


def _read_quantifier(pat: str, i: int) -> tuple[tuple[bool, bool] | None, int]:
    """Return ((is_iterating, is_nullable), next_index) or (None, i)."""
    n = len(pat)
    c = pat[i]
    if c == "*":
        j = i + 1
        if j < n and pat[j] in "?+":
            j += 1
        return ((True, True), j)
    if c == "+":
        j = i + 1
        if j < n and pat[j] in "?+":
            j += 1
        return ((True, False), j)
    if c == "?":
        j = i + 1
        if j < n and pat[j] in "?+":
            j += 1
        return ((False, True), j)
    if c == "{":
        m = re.match(r"\{(\d*)(,(\d*))?\}", pat[i:])
        if m:
            lo_s, comma, hi_s = m.group(1), m.group(2), m.group(3)
            j = i + m.end()
            if j < n and pat[j] in "?+":
                j += 1
            lo = int(lo_s) if lo_s else 0
            if comma is None:
                iterating = lo >= 2
                nullable = lo == 0
            else:
                iterating = (hi_s == "") or (hi_s is not None and int(hi_s) >= 2)
                nullable = lo == 0
            return ((iterating, nullable), j)
        return (None, i)
    return (None, i)


def _split_top_level_alts(body: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_class = False
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == "\\" and i + 1 < n:
            buf.append(body[i : i + 2])
            i += 2
            continue
        if in_class:
            buf.append(c)
            if c == "]":
                in_class = False
            i += 1
            continue
        if c == "[":
            in_class = True
            buf.append(c)
            i += 1
            if i < n and body[i] == "^":
                buf.append(body[i])
                i += 1
            if i < n and body[i] == "]":
                buf.append(body[i])
                i += 1
            continue
        if c == "(":
            depth += 1
            buf.append(c)
            i += 1
            continue
        if c == ")":
            depth = max(0, depth - 1)
            buf.append(c)
            i += 1
            continue
        if c == "|" and depth == 0:
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(c)
        i += 1
    parts.append("".join(buf))
    return parts


def _is_plain_literal(branch: str) -> bool:
    return bool(branch) and not any(ch in branch for ch in r"\^$.*+?()[]{}|")


def _branch_first_charset(branch: str, ignorecase: bool, dotall: bool) -> _CharSet | None:
    if not branch:
        return None
    c = branch[0]
    if c in "^$(":
        return None
    if c == ".":
        return _CharSet.any_char(dotall)
    if c == "[":
        cs, next_i = _parse_char_class(branch, 0, ignorecase)
        if next_i < len(branch):
            q, _ = _read_quantifier(branch, next_i)
            if q is not None and q[1]:
                return None
        return cs
    if c == "\\":
        if len(branch) < 2 or branch[1] in "bBAZ123456789":
            return None
        cs = _CharSet.from_escape(branch[1], ignorecase)
        if len(branch) > 2:
            q, _ = _read_quantifier(branch, 2)
            if q is not None and q[1]:
                return None
        return cs
    cs = _CharSet.from_char(c, ignorecase)
    if len(branch) > 1:
        q, _ = _read_quantifier(branch, 1)
        if q is not None and q[1]:
            return None
    return cs


def _has_overlapping_alternation(body: str, ignorecase: bool, dotall: bool) -> bool:
    alts = _split_top_level_alts(body)
    if len(alts) < 2:
        return False
    if all(_is_plain_literal(a) for a in alts):
        norm = [a.lower() for a in alts] if ignorecase else alts
        for idx, a in enumerate(norm):
            for jdx, b in enumerate(norm):
                if idx != jdx and (a == b or b.startswith(a)):
                    return True
        return False
    firsts: list[_CharSet] = []
    for alt in alts:
        cs = _branch_first_charset(alt, ignorecase, dotall)
        if cs is None:
            return True
        for prev in firsts:
            if prev.overlaps(cs):
                return True
        firsts.append(cs)
    return False


def _is_delimiter_separated_nested_safe(frame: dict[str, Any]) -> bool:
    if frame["has_alt"] or frame["has_sub_quant_group"] or frame["has_lookaround"]:
        return False
    items = frame["items"]
    if len(items) < 2:
        return False
    if not items[0][3]:
        delim = items[0][2]
        if not delim.is_empty() and all(not delim.overlaps(it[2]) for it in items[1:]):
            return True
    if not items[-1][3]:
        delim = items[-1][2]
        if not delim.is_empty() and all(not delim.overlaps(it[2]) for it in items[:-1]):
            return True
    return False


def has_nested_quantifier(pattern: str) -> tuple[bool, str]:
    r"""Static alphabet-aware ReDoS screen for policy regex patterns (W9-C1).

    Rejects:
      1. Nested quantifiers across arbitrary group depth (`(a+)+`, `((a+))+`,
         `(?:(a+))+`, `([a-z]+){2,}`), while allowing single-branch repeated
         groups guarded by a mandatory disjoint delimiter (`(?:\.[a-z0-9]+)*`).
      2. Backreferences (`\1`..`\9`, `(?P=name)`).
      3. Overlapping adjacent iterating quantifiers (`LAST(A) ∩ FIRST(B) != ∅`),
         including through nullable bridges (`a+b*a+`, `\d+\w+`, `.*.*b`),
         while permitting disjoint adjacent loops (`a+b+`, `[a-z]+[0-9]+`,
         `\s+\S+`).
      4. Overlapping alternations inside iterated groups (`(a|aa)+`,
         `([a-z]|[a-f])+`), while allowing disjoint alternations (`(a|b)+`,
         `(foo|bar|baz)+`, `([a-z]|[0-9])+`).
    """
    ignorecase = bool(re.search(r"\(\?[a-z]*i", pattern))
    dotall = bool(re.search(r"\(\?[a-z]*s", pattern))

    stack: list[dict[str, Any]] = []
    adj_stack: list[_CharSet | None] = [None]

    def _on_atom(
        first_cs: _CharSet,
        last_cs: _CharSet,
        all_cs: _CharSet,
        q: tuple[bool, bool] | None,
        pos: int,
    ) -> tuple[bool, str] | None:
        if stack:
            stack[-1]["charset"] = stack[-1]["charset"].union(all_cs)
            stack[-1]["items"].append((first_cs, last_cs, all_cs, q is not None))
        if q is not None:
            is_iter, is_nullable = q
            if stack:
                stack[-1]["has_quant"] = True
            prev = adj_stack[-1]
            if is_iter:
                if prev is not None and prev.overlaps(first_cs):
                    return (True, f"overlapping adjacent iterating quantifiers near index {pos}: {pattern!r}")
                adj_stack[-1] = prev.union(last_cs) if (prev is not None and is_nullable) else last_cs
            else:
                if not is_nullable:
                    adj_stack[-1] = None
        else:
            adj_stack[-1] = None
        return None

    i, n = 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "\\":
            if i + 1 < n and pattern[i + 1] in "123456789":
                return (True, f"backreference \\{pattern[i + 1]} near index {i}: {pattern!r}")
            atom_start = i
            code = pattern[i + 1] if i + 1 < n else ""
            i += 2
            if code in "bBAZ":
                continue
            cs = _CharSet.from_escape(code, ignorecase)
            q, j = _read_quantifier(pattern, i) if i < n else (None, i)
            err = _on_atom(cs, cs, cs, q, atom_start)
            if err:
                return err
            i = j
            continue
        if c == "[":
            atom_start = i
            cs, i = _parse_char_class(pattern, i, ignorecase)
            q, j = _read_quantifier(pattern, i) if i < n else (None, i)
            err = _on_atom(cs, cs, cs, q, atom_start)
            if err:
                return err
            i = j
            continue
        if c == "(":
            if pattern.startswith("(?#", i):
                end = pattern.find(")", i)
                i = n if end == -1 else end + 1
                continue
            i += 1
            body_start = i
            is_lookaround = False
            if i < n and pattern[i] == "?":
                i += 1
                if i < n and pattern[i] == "P":
                    i += 1
                    if i < n and pattern[i] == "<":
                        end = pattern.find(">", i)
                        i = n if end == -1 else end + 1
                        body_start = i
                    elif i < n and pattern[i] == "=":
                        return (True, f"named backreference (?P=...) near index {i}: {pattern!r}")
                elif i < n and pattern[i] in "<=":
                    is_lookaround = True
                    i += 1
                    if i < n and pattern[i - 1] == "<" and pattern[i] in "=!":
                        i += 1
                    body_start = i
                elif i < n and pattern[i] in ":!":
                    if pattern[i] == "!":
                        is_lookaround = True
                    i += 1
                    body_start = i
                else:
                    while i < n and pattern[i] not in ":)":
                        i += 1
                    if i < n and pattern[i] == ":":
                        i += 1
                        body_start = i
                    elif i < n and pattern[i] == ")":
                        i += 1
                        continue
            stack.append({
                "has_quant": False,
                "has_alt": False,
                "has_sub_quant_group": False,
                "has_lookaround": False,
                "body_start": body_start,
                "charset": _CharSet.empty(),
                "items": [],
                "is_lookaround": is_lookaround,
            })
            adj_stack.append(None)
            continue
        if c == ")":
            if not stack:
                return (False, "unbalanced (compile would have failed)")
            frame = stack.pop()
            inner_tail = adj_stack.pop()
            body = pattern[frame["body_start"] : i]
            q, j = _read_quantifier(pattern, i + 1) if i + 1 < n else (None, i + 1)
            if frame["is_lookaround"]:
                if stack:
                    stack[-1]["has_lookaround"] = True
                    if frame["has_quant"]:
                        stack[-1]["has_quant"] = True
                i = j if q is not None else i + 1
                continue
            grp_all = frame["charset"] if not frame["charset"].is_empty() else _CharSet.any_char(dotall)
            if not frame["has_alt"] and frame["items"]:
                grp_first = frame["items"][0][0] if not frame["items"][0][3] else grp_all
                grp_last = frame["items"][-1][1] if not frame["items"][-1][3] else grp_all
            else:
                grp_first = grp_all
                grp_last = grp_all
            if q is not None:
                is_iter, _ = q
                if is_iter and frame["has_quant"] and not _is_delimiter_separated_nested_safe(frame):
                    return (True, f"nested quantifier near index {i}: {pattern!r}")
                if is_iter and _has_overlapping_alternation(body, ignorecase, dotall):
                    return (True, f"overlapping alternation in iterated group near index {i}: {pattern!r}")
                if stack and frame["has_quant"]:
                    stack[-1]["has_sub_quant_group"] = True
                err = _on_atom(grp_first, grp_last, grp_all, q, i)
                if err:
                    return err
                i = j
            else:
                if stack:
                    if frame["has_quant"]:
                        stack[-1]["has_quant"] = True
                        stack[-1]["has_sub_quant_group"] = True
                    stack[-1]["charset"] = stack[-1]["charset"].union(grp_all)
                    stack[-1]["items"].append((grp_first, grp_last, grp_all, frame["has_quant"]))
                adj_stack[-1] = inner_tail
                i += 1
            continue
        if c == "|":
            if stack:
                stack[-1]["has_alt"] = True
            adj_stack[-1] = None
            i += 1
            continue
        if c in "^$":
            i += 1
            continue
        atom_start = i
        cs = _CharSet.any_char(dotall) if c == "." else _CharSet.from_char(c, ignorecase)
        i += 1
        q, j = _read_quantifier(pattern, i) if i < n else (None, i)
        err = _on_atom(cs, cs, cs, q, atom_start)
        if err:
            return err
        i = j
    return (False, "")

class ReasonCode(str, Enum):
    ALLOWED = "ALLOWED"
    DENY_ALL_ACTIVE = "DENY_ALL_ACTIVE"
    TOOL_DENYLISTED = "TOOL_DENYLISTED"
    TOOL_NOT_ALLOWLISTED = "TOOL_NOT_ALLOWLISTED"
    INVALID_ARGUMENTS = "INVALID_ARGUMENTS"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    ARG_POLICY_VIOLATION = "ARG_POLICY_VIOLATION"
    HUMAN_GATE_REQUIRED = "HUMAN_GATE_REQUIRED"
    HUMAN_GATE_INVALID = "HUMAN_GATE_INVALID"
    TOOL_SHADOWING_DETECTED = "TOOL_SHADOWING_DETECTED"


@dataclass(frozen=True)
class ArgConstraint:
    """Deterministic structural constraint on a single tool argument."""

    allowed_values: tuple[Any, ...] | None = None
    allowed_prefixes: tuple[str, ...] | None = None
    allowed_suffixes: tuple[str, ...] | None = None
    min_value: int | float | None = None
    max_value: int | float | None = None
    regex_patterns: tuple[str, ...] | None = None
    required: bool = False

    def __post_init__(self) -> None:
        """Fail fast at construction: invalid types or dangerous regex
        shapes raise ValueError here, never at decision time."""
        if self.allowed_values is not None:
            for item in self.allowed_values:
                try:
                    canonical_json(item)
                except CanonicalizationError as exc:
                    raise ValueError(f"allowed_values contains non-canonical value: {exc}") from exc
        for bound, label in ((self.min_value, "min_value"), (self.max_value, "max_value")):
            if bound is not None:
                if isinstance(bound, bool) or not isinstance(bound, (int, float)):
                    raise ValueError(f"{label} must be int or float, got {type(bound).__name__}")
                if isinstance(bound, float) and not math.isfinite(bound):
                    raise ValueError(f"{label} must be finite (NaN/Infinity rejected)")
        for seq, label in (
            (self.allowed_prefixes, "allowed_prefixes"),
            (self.allowed_suffixes, "allowed_suffixes"),
        ):
            if seq is not None and not all(isinstance(x, str) for x in seq):
                raise ValueError(f"{label} must contain only str")
        if self.regex_patterns is not None:
            for pattern in self.regex_patterns:
                if not isinstance(pattern, str):
                    raise ValueError(f"regex pattern must be str, got {type(pattern).__name__}")
                _compile_pattern(pattern)  # raises ValueError on invalid regex
                nested, detail = has_nested_quantifier(pattern)
                if nested:
                    raise ValueError(
                        f"regex pattern {pattern!r} rejected: catastrophic "
                        f"backtracking risk ({detail}). Rewrite without a "
                        f"quantified group containing a quantified element."
                    )

    def validate(self, value: Any) -> str | None:
        """Returns `None` if valid, otherwise a concise reason string."""
        if self.allowed_values is not None:
            if not any(
                type(value) is type(allowed) and value == allowed
                for allowed in self.allowed_values
            ):
                return "value not in allowed_values"

        if self.allowed_prefixes is not None:
            if not isinstance(value, str) or not any(
                value.startswith(p) for p in self.allowed_prefixes
            ):
                return "string does not match allowed_prefixes"

        if self.allowed_suffixes is not None:
            if not isinstance(value, str) or not any(
                value.endswith(s) for s in self.allowed_suffixes
            ):
                return "string does not match allowed_suffixes"

        if self.min_value is not None or self.max_value is not None:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return "numeric bound requires int or float"
            if isinstance(value, float) and not math.isfinite(value):
                return "non-finite float rejected"
            if self.min_value is not None and value < self.min_value:
                return f"value {value} < min_value {self.min_value}"
            if self.max_value is not None and value > self.max_value:
                return f"value {value} > max_value {self.max_value}"

        if self.regex_patterns is not None:
            if not isinstance(value, str):
                return "regex_patterns requires string"
            if len(value) > MAX_REGEX_INPUT_LEN:
                return f"regex input length {len(value)} exceeds limit {MAX_REGEX_INPUT_LEN}"
            for pattern in self.regex_patterns:
                # Patterns were compiled and screened in __post_init__;
                # re.compile is cached by the re module, so this is cheap.
                if _compile_pattern(pattern).fullmatch(value) is None:
                    return f"string failed regex pattern {pattern!r}"

        return None

    def compose(self, other: ArgConstraint) -> ArgConstraint:
        """Monotone meet: every value accepted by the result is accepted by BOTH."""
        # Allowed values: intersection
        if self.allowed_values is None:
            vals = other.allowed_values
        elif other.allowed_values is None:
            vals = self.allowed_values
        else:
            vals = tuple(
                v
                for v in self.allowed_values
                if any(type(v) is type(ov) and v == ov for ov in other.allowed_values)
            )

        # Prefixes: keep prefixes that satisfy both sets (if disjoint -> empty tuple -> fail-closed)
        if self.allowed_prefixes is None:
            prefixes = other.allowed_prefixes
        elif other.allowed_prefixes is None:
            prefixes = self.allowed_prefixes
        else:
            merged_p = [
                p for p in self.allowed_prefixes if any(p.startswith(op) for op in other.allowed_prefixes)
            ] + [
                op for op in other.allowed_prefixes if any(op.startswith(p) for p in self.allowed_prefixes)
            ]
            prefixes = tuple(dict.fromkeys(merged_p))

        # Suffixes: keep suffixes satisfying both sets
        if self.allowed_suffixes is None:
            suffixes = other.allowed_suffixes
        elif other.allowed_suffixes is None:
            suffixes = self.allowed_suffixes
        else:
            merged_s = [
                s for s in self.allowed_suffixes if any(s.endswith(os_) for os_ in other.allowed_suffixes)
            ] + [
                os_ for os_ in other.allowed_suffixes if any(os_.endswith(s) for s in self.allowed_suffixes)
            ]
            suffixes = tuple(dict.fromkeys(merged_s))

        # Numeric bounds: max of mins, min of maxs (empty interval min > max fails closed)
        mins = [x for x in (self.min_value, other.min_value) if x is not None]
        maxs = [x for x in (self.max_value, other.max_value) if x is not None]
        min_v = max(mins) if mins else None
        max_v = min(maxs) if maxs else None

        # Regex patterns: conjunction (all patterns from both must match)
        if self.regex_patterns is None:
            pats = other.regex_patterns
        elif other.regex_patterns is None:
            pats = self.regex_patterns
        else:
            pats = tuple(dict.fromkeys(self.regex_patterns + other.regex_patterns))

        return ArgConstraint(
            allowed_values=vals,
            allowed_prefixes=prefixes,
            allowed_suffixes=suffixes,
            min_value=min_v,
            max_value=max_v,
            regex_patterns=pats,
            required=self.required or other.required,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.allowed_values is not None:
            out["allowed_values"] = list(self.allowed_values)
        if self.allowed_prefixes is not None:
            out["allowed_prefixes"] = list(self.allowed_prefixes)
        if self.allowed_suffixes is not None:
            out["allowed_suffixes"] = list(self.allowed_suffixes)
        if self.min_value is not None:
            out["min_value"] = self.min_value
        if self.max_value is not None:
            out["max_value"] = self.max_value
        if self.regex_patterns is not None:
            out["regex_patterns"] = list(self.regex_patterns)
        if self.required:
            out["required"] = True
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ArgConstraint:
        if not isinstance(data, Mapping):
            raise ValueError("arg constraint must be an object")
        if "allowed_values" in data and not isinstance(data["allowed_values"], list):
            raise ValueError("allowed_values must be a list")
        for key in ("allowed_prefixes", "allowed_suffixes", "regex_patterns"):
            if key in data:
                if not isinstance(data[key], list) or not all(
                    isinstance(x, str) for x in data[key]
                ):
                    raise ValueError(f"{key} must be a list of str")
        if "required" in data and not isinstance(data["required"], bool):
            raise ValueError("required must be bool")
        return cls(
            allowed_values=tuple(data["allowed_values"]) if "allowed_values" in data else None,
            allowed_prefixes=tuple(data["allowed_prefixes"]) if "allowed_prefixes" in data else None,
            allowed_suffixes=tuple(data["allowed_suffixes"]) if "allowed_suffixes" in data else None,
            min_value=data.get("min_value"),
            max_value=data.get("max_value"),
            regex_patterns=tuple(data["regex_patterns"]) if "regex_patterns" in data else None,
            required=bool(data.get("required", False)),
        )


@dataclass(frozen=True)
class Policy:
    """Immutable, fail-closed tool execution policy."""

    deny_all: bool = False
    denylist: frozenset[str] = field(default_factory=frozenset)
    allowlist: frozenset[str] = field(default_factory=frozenset)
    arg_constraints: Mapping[str, Mapping[str, ArgConstraint]] = field(default_factory=dict)
    human_gate_tools: frozenset[str] = field(default_factory=frozenset)
    max_payload_bytes: int = 1_048_576  # 1 MiB

    def compose(self, other: Policy) -> Policy:
        """Monotone lattice meet: the composed policy never loosens either input."""
        merged_allow = self.allowlist & other.allowlist
        merged_deny_all = self.deny_all or other.deny_all or (len(merged_allow) == 0)
        merged_denylist = self.denylist | other.denylist
        merged_human = self.human_gate_tools | other.human_gate_tools
        merged_cap = min(self.max_payload_bytes, other.max_payload_bytes)

        merged_constraints: dict[str, dict[str, ArgConstraint]] = {}
        all_tools = set(self.arg_constraints.keys()) | set(other.arg_constraints.keys())
        for tool in sorted(all_tools):
            c1 = self.arg_constraints.get(tool, {})
            c2 = other.arg_constraints.get(tool, {})
            tool_map: dict[str, ArgConstraint] = {}
            for arg in sorted(set(c1.keys()) | set(c2.keys())):
                if arg in c1 and arg in c2:
                    tool_map[arg] = c1[arg].compose(c2[arg])
                elif arg in c1:
                    tool_map[arg] = c1[arg]
                else:
                    tool_map[arg] = c2[arg]
            merged_constraints[tool] = tool_map

        return Policy(
            deny_all=merged_deny_all,
            denylist=merged_denylist,
            allowlist=merged_allow,
            arg_constraints=merged_constraints,
            human_gate_tools=merged_human,
            max_payload_bytes=merged_cap,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowlist": sorted(self.allowlist),
            "arg_constraints": {
                tool: {arg: c.to_dict() for arg, c in sorted(args.items())}
                for tool, args in sorted(self.arg_constraints.items())
            },
            "deny_all": self.deny_all,
            "denylist": sorted(self.denylist),
            "human_gate_tools": sorted(self.human_gate_tools),
            "max_payload_bytes": self.max_payload_bytes,
        }

    def to_canonical_json(self) -> str:
        return canonical_json(self.to_dict())

    def digest(self) -> str:
        return sha256_canonical(self.to_dict())

    @classmethod
    def from_json(cls, raw: str) -> Policy:
        def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            obj: dict[str, Any] = {}
            for key, val in pairs:
                if key in obj:
                    raise ValueError(f"duplicate key in policy JSON: {key!r}")
                obj[key] = val
            return obj

        data = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
        if not isinstance(data, dict):
            raise ValueError("policy JSON must be an object")
        if not isinstance(data.get("deny_all", False), bool):
            raise ValueError("deny_all must be bool")
        for key in ("denylist", "allowlist", "human_gate_tools"):
            v = data.get(key, [])
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ValueError(f"{key} must be a list of str")
        max_payload = data.get("max_payload_bytes", 1_048_576)
        if isinstance(max_payload, bool) or not isinstance(max_payload, int) or max_payload < 0:
            raise ValueError("max_payload_bytes must be a non-negative int")
        raw_constraints = data.get("arg_constraints", {})
        if not isinstance(raw_constraints, dict):
            raise ValueError("arg_constraints must be an object")
        for tool, args in raw_constraints.items():
            if not isinstance(tool, str) or not isinstance(args, dict):
                raise ValueError("arg_constraints must map tool names to objects")
        constraints = {
            tool: {arg: ArgConstraint.from_dict(cfg) for arg, cfg in args.items()}
            for tool, args in raw_constraints.items()
        }
        return cls(
            deny_all=bool(data.get("deny_all", False)),
            denylist=frozenset(data.get("denylist", [])),
            allowlist=frozenset(data.get("allowlist", [])),
            arg_constraints=constraints,
            human_gate_tools=frozenset(data.get("human_gate_tools", [])),
            max_payload_bytes=max_payload,
        )


@dataclass(frozen=True)
class Decision:
    """Auditable decision emitted by `GateEngine.evaluate`."""

    allowed: bool
    reason_code: ReasonCode
    detail: str
    policy_digest: str
    args_digest: str


def make_hmac_approval_token(secret: bytes, tool_name: str, canonical_args_digest: str) -> str:
    """Helper to bind an approval receipt to a specific `(tool_name, args_digest)` pair."""
    msg = f"sektron.human_gate.v1|{tool_name}|{canonical_args_digest}".encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


class GateEngine:
    """Deterministic 5-stage fail-closed evaluator for AI agent tool calls."""

    def __init__(
        self,
        policy: Policy,
        *,
        approval_verifier: Callable[[str, str, str], bool] | None = None,
    ) -> None:
        self.policy = policy
        self._policy_digest = policy.digest()
        self._approval_verifier = approval_verifier

    def evaluate(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        *,
        approval_token: str | None = None,
    ) -> Decision:
        # Stage 1: deny_all kill-switch
        if self.policy.deny_all:
            return Decision(
                allowed=False,
                reason_code=ReasonCode.DENY_ALL_ACTIVE,
                detail="policy deny_all is active",
                policy_digest=self._policy_digest,
                args_digest="",
            )

        # Stage 2: denylist
        if not isinstance(tool_name, str) or not tool_name:
            return Decision(
                allowed=False,
                reason_code=ReasonCode.INVALID_ARGUMENTS,
                detail="tool_name must be a non-empty string",
                policy_digest=self._policy_digest,
                args_digest="",
            )
        if tool_name in self.policy.denylist:
            return Decision(
                allowed=False,
                reason_code=ReasonCode.TOOL_DENYLISTED,
                detail=f"tool {tool_name!r} is explicitly denylisted",
                policy_digest=self._policy_digest,
                args_digest="",
            )

        # Stage 3: allowlist (fail-closed if empty or absent)
        if tool_name not in self.policy.allowlist:
            return Decision(
                allowed=False,
                reason_code=ReasonCode.TOOL_NOT_ALLOWLISTED,
                detail=f"tool {tool_name!r} is not in allowlist",
                policy_digest=self._policy_digest,
                args_digest="",
            )

        # Stage 4: canonicalization, payload cap, and approval-key smuggling strip
        if not isinstance(arguments, Mapping):
            return Decision(
                allowed=False,
                reason_code=ReasonCode.INVALID_ARGUMENTS,
                detail="arguments must be a JSON object mapping",
                policy_digest=self._policy_digest,
                args_digest="",
            )
        cleaned_args = {k: v for k, v in arguments.items() if k != APPROVAL_SMUGGLE_KEY}
        try:
            canon = canonical_json(cleaned_args)
        except CanonicalizationError as exc:
            return Decision(
                allowed=False,
                reason_code=ReasonCode.INVALID_ARGUMENTS,
                detail=f"canonicalization failed: {exc}",
                policy_digest=self._policy_digest,
                args_digest="",
            )
        raw_bytes = canon.encode("utf-8")
        args_digest = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()
        if len(raw_bytes) > self.policy.max_payload_bytes:
            return Decision(
                allowed=False,
                reason_code=ReasonCode.PAYLOAD_TOO_LARGE,
                detail=f"canonical args size {len(raw_bytes)} > limit {self.policy.max_payload_bytes}",
                policy_digest=self._policy_digest,
                args_digest=args_digest,
            )

        # Stage 5a: per-argument constraints
        tool_constraints = self.policy.arg_constraints.get(tool_name, {})
        for arg_name, constraint in tool_constraints.items():
            if arg_name not in cleaned_args:
                if constraint.required:
                    return Decision(
                        allowed=False,
                        reason_code=ReasonCode.ARG_POLICY_VIOLATION,
                        detail=f"required argument {arg_name!r} missing",
                        policy_digest=self._policy_digest,
                        args_digest=args_digest,
                    )
                continue
            err = constraint.validate(cleaned_args[arg_name])
            if err is not None:
                return Decision(
                    allowed=False,
                    reason_code=ReasonCode.ARG_POLICY_VIOLATION,
                    detail=f"argument {arg_name!r}: {err}",
                    policy_digest=self._policy_digest,
                    args_digest=args_digest,
                )

        # Stage 5b: human gate (never trusts smuggled keys inside `arguments`)
        if tool_name in self.policy.human_gate_tools:
            if approval_token is None or approval_token == "":
                return Decision(
                    allowed=False,
                    reason_code=ReasonCode.HUMAN_GATE_REQUIRED,
                    detail=f"tool {tool_name!r} requires explicit out-of-band human approval",
                    policy_digest=self._policy_digest,
                    args_digest=args_digest,
                )
            if not isinstance(approval_token, str):
                return Decision(
                    allowed=False,
                    reason_code=ReasonCode.HUMAN_GATE_INVALID,
                    detail=f"approval_token must be str, got {type(approval_token).__name__}",
                    policy_digest=self._policy_digest,
                    args_digest=args_digest,
                )
            if self._approval_verifier is None:
                return Decision(
                    allowed=False,
                    reason_code=ReasonCode.HUMAN_GATE_INVALID,
                    detail="human_gate tool has no approval_verifier configured (fail-closed)",
                    policy_digest=self._policy_digest,
                    args_digest=args_digest,
                )
            try:
                verified = bool(self._approval_verifier(tool_name, args_digest, approval_token))
            except Exception as exc:
                return Decision(
                    allowed=False,
                    reason_code=ReasonCode.HUMAN_GATE_INVALID,
                    detail=f"approval_verifier raised {type(exc).__name__} (fail-closed)",
                    policy_digest=self._policy_digest,
                    args_digest=args_digest,
                )
            if not verified:
                return Decision(
                    allowed=False,
                    reason_code=ReasonCode.HUMAN_GATE_INVALID,
                    detail="human approval token did not verify for (tool_name, args_digest)",
                    policy_digest=self._policy_digest,
                    args_digest=args_digest,
                )

        return Decision(
            allowed=True,
            reason_code=ReasonCode.ALLOWED,
            detail="all 5 policy stages satisfied",
            policy_digest=self._policy_digest,
            args_digest=args_digest,
        )


@dataclass(frozen=True)
class ToolDriftResult:
    ok: bool
    reason_code: ReasonCode
    added: tuple[str, ...]
    removed: tuple[str, ...]
    modified: tuple[str, ...]
    errors: tuple[str, ...] = ()


def _tools_index(
    tools: list[Mapping[str, Any]], side: str
) -> tuple[dict[str, str], list[str]]:
    """Indexes a tools/list by name, collecting malformed entries instead
    of raising: non-list inputs, non-canonical values (NaN/surrogates),
    missing/invalid 'name', or duplicate names surface as deny verdicts."""
    index: dict[str, str] = {}
    errors: list[str] = []
    if not isinstance(tools, (list, tuple)):
        errors.append(f"{side}: tools list must be a list, got {type(tools).__name__}")
        return index, errors
    for pos, entry in enumerate(tools):
        if not isinstance(entry, Mapping):
            errors.append(f"{side}[{pos}]: entry is not an object")
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            errors.append(f"{side}[{pos}]: missing or invalid 'name'")
            continue
        if name in index:
            errors.append(f"{side}[{pos}]: duplicate tool name {name!r}")
            continue
        try:
            index[name] = sha256_canonical(entry)
        except CanonicalizationError as exc:
            errors.append(f"{side}[{pos}] ({name!r}): non-canonical schema ({exc})")
            continue
    return index, errors


def verify_tools_list(
    pinned_tools: list[Mapping[str, Any]],
    live_tools: list[Mapping[str, Any]],
) -> ToolDriftResult:
    """Detects rug-pulls / tool shadowing between a pinned and live `tools/list`.

    Malformed entries (non-object, missing/invalid 'name', duplicate name)
    are reported in `errors` with ok=False — they never raise.
    """
    pinned_map, pinned_errors = _tools_index(pinned_tools, "pinned")
    live_map, live_errors = _tools_index(live_tools, "live")
    errors = tuple(pinned_errors + live_errors)
    if errors:
        return ToolDriftResult(
            ok=False,
            reason_code=ReasonCode.TOOL_SHADOWING_DETECTED,
            added=(),
            removed=(),
            modified=(),
            errors=errors,
        )

    added = tuple(sorted(set(live_map) - set(pinned_map)))
    removed = tuple(sorted(set(pinned_map) - set(live_map)))
    modified = tuple(
        sorted(
            name
            for name in (set(pinned_map) & set(live_map))
            if pinned_map[name] != live_map[name]
        )
    )
    ok = not (added or removed or modified)
    return ToolDriftResult(
        ok=ok,
        reason_code=ReasonCode.ALLOWED if ok else ReasonCode.TOOL_SHADOWING_DETECTED,
        added=added,
        removed=removed,
        modified=modified,
    )
