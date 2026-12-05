"""Fail-closed 5-stage policy engine and monotone lattice composition."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
import re
import unicodedata
from pathlib import Path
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


def _read_escape(
    pattern: str, idx: int, ignorecase: bool
) -> tuple[_CharSet | None, int, bool]:
    r"""Consumes a full regex escape starting at `pattern[idx] == '\\'` (L-02).

    Returns `(charset_or_none_for_anchor, next_index, is_backref)`.
    Handles multi-char escapes (`\xHH`, `\uHHHH`, `\UNNNNNNNN`, `\N{name}`,
    octals `\0`, `\0o`, `\0oo`, `\100`..`\377`) as a single atom so trailing
    digits/braces never reset adjacent-quantifier tracking.
    """
    n = len(pattern)
    if idx + 1 >= n:
        return (None, idx + 1, False)
    code = pattern[idx + 1]
    if code in "bBAZ":
        return (None, idx + 2, False)
    if code == "0":
        j = idx + 2
        while j < n and j < idx + 4 and pattern[j] in "01234567":
            j += 1
        val = int(pattern[idx + 1 : j], 8)
        return (_CharSet.from_char(chr(val), ignorecase), j, False)
    if code in "123456789":
        if (
            code in "123"
            and idx + 3 < n
            and pattern[idx + 2] in "01234567"
            and pattern[idx + 3] in "01234567"
        ):
            val = int(pattern[idx + 1 : idx + 4], 8)
            return (_CharSet.from_char(chr(val), ignorecase), idx + 4, False)
        return (None, idx + 2, True)
    if code == "x":
        if idx + 4 <= n and all(ch in "0123456789abcdefABCDEF" for ch in pattern[idx + 2 : idx + 4]):
            val = int(pattern[idx + 2 : idx + 4], 16)
            return (_CharSet.from_char(chr(val), ignorecase), idx + 4, False)
        return (_CharSet.any_char(True), idx + 2, False)
    if code == "u":
        if idx + 6 <= n and all(ch in "0123456789abcdefABCDEF" for ch in pattern[idx + 2 : idx + 6]):
            val = int(pattern[idx + 2 : idx + 6], 16)
            return (_CharSet.from_char(chr(val), ignorecase), idx + 6, False)
        return (_CharSet.any_char(True), idx + 2, False)
    if code == "U":
        if idx + 10 <= n and all(ch in "0123456789abcdefABCDEF" for ch in pattern[idx + 2 : idx + 10]):
            val = int(pattern[idx + 2 : idx + 10], 16)
            if 0 <= val <= 0x10FFFF:
                return (_CharSet.from_char(chr(val), ignorecase), idx + 10, False)
        return (_CharSet.any_char(True), idx + 2, False)
    if code == "N" and idx + 2 < n and pattern[idx + 2] == "{":
        end = pattern.find("}", idx + 3)
        if end != -1:
            name = pattern[idx + 3 : end]
            try:
                resolved = unicodedata.lookup(name)
                return (_CharSet.from_char(resolved, ignorecase), end + 1, False)
            except KeyError:
                return (_CharSet.any_char(True), end + 1, False)
        return (_CharSet.any_char(True), idx + 2, False)
    return (_CharSet.from_escape(code, ignorecase), idx + 2, False)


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
        cs, next_i, is_backref = _read_escape(branch, 0, ignorecase)
        if is_backref or cs is None:
            return None
        if next_i < len(branch):
            q, _ = _read_quantifier(branch, next_i)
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
        item_nullable = bool(q[1]) if q is not None else False
        if stack:
            stack[-1]["charset"] = stack[-1]["charset"].union(all_cs)
            stack[-1]["items"].append((first_cs, last_cs, all_cs, q is not None))
            if not item_nullable:
                stack[-1]["branch_nullable"] = False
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
            atom_start = i
            cs, next_i, is_backref = _read_escape(pattern, i, ignorecase)
            if is_backref:
                return (True, f"backreference \\{pattern[i + 1]} near index {i}: {pattern!r}")
            i = next_i
            if cs is None:
                continue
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
                "branch_nullable": True,
                "any_branch_nullable": False,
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
            grp_nullable = frame["any_branch_nullable"] or frame["branch_nullable"]
            grp_all = frame["charset"] if not frame["charset"].is_empty() else _CharSet.any_char(dotall)
            if not frame["has_alt"] and frame["items"]:
                grp_first = frame["items"][0][0] if not frame["items"][0][3] else grp_all
                grp_last = frame["items"][-1][1] if not frame["items"][-1][3] else grp_all
            else:
                grp_first = grp_all
                grp_last = grp_all
            if q is not None:
                is_iter, q_nullable = q
                if is_iter and frame["has_quant"] and not _is_delimiter_separated_nested_safe(frame):
                    return (True, f"nested quantifier near index {i}: {pattern!r}")
                if is_iter and _has_overlapping_alternation(body, ignorecase, dotall):
                    return (True, f"overlapping alternation in iterated group near index {i}: {pattern!r}")
                if stack and frame["has_quant"]:
                    stack[-1]["has_sub_quant_group"] = True
                eff_q = (is_iter, q_nullable or grp_nullable)
                err = _on_atom(grp_first, grp_last, grp_all, eff_q, i)
                if err:
                    return err
                i = j
            else:
                if stack:
                    if frame["has_quant"]:
                        stack[-1]["has_quant"] = True
                        stack[-1]["has_sub_quant_group"] = True
                    if not grp_nullable:
                        stack[-1]["branch_nullable"] = False
                    stack[-1]["charset"] = stack[-1]["charset"].union(grp_all)
                    stack[-1]["items"].append((grp_first, grp_last, grp_all, frame["has_quant"]))
                prev_before = adj_stack[-1]
                if grp_nullable:
                    if prev_before is not None and inner_tail is not None:
                        adj_stack[-1] = prev_before.union(inner_tail)
                    elif prev_before is not None:
                        adj_stack[-1] = prev_before
                    else:
                        adj_stack[-1] = inner_tail
                else:
                    adj_stack[-1] = inner_tail
                i += 1
            continue
        if c == "|":
            if stack:
                stack[-1]["has_alt"] = True
                if stack[-1]["branch_nullable"]:
                    stack[-1]["any_branch_nullable"] = True
                stack[-1]["branch_nullable"] = True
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


_JSON_SCHEMA_TYPES = frozenset(
    {"string", "integer", "number", "boolean", "array", "object", "null"}
)


def _matches_json_type(value: Any, schema_type: str) -> bool:
    if schema_type == "null":
        return value is None
    if schema_type == "boolean":
        return isinstance(value, bool)
    if schema_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if schema_type == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        return not isinstance(value, float) or math.isfinite(value)
    if schema_type == "string":
        return isinstance(value, str)
    if schema_type == "array":
        return isinstance(value, list)
    if schema_type == "object":
        return isinstance(value, dict)
    return False


def _prefix_matches(value: str, prefix: str) -> bool:
    r"""Checks `allowed_prefixes` with canonical path/symlink resolution (M1, BF-30).

    For filesystem-like prefixes (containing `/` or `\\`, excluding URL schemes `://`),
    resolves `..` segments and symlinks before checking containment so traversal
    (`sandbox/../outside.txt`) and symlinks escaping the prefix fail closed.
    """
    if "\x00" in value or "\x00" in prefix:
        return False
    if "://" not in prefix and ("/" in prefix or "\\" in prefix):
        norm_val = value.replace("\\", "/")
        norm_pre = prefix.replace("\\", "/")
        try:
            p_val = Path(norm_val).resolve()
            p_pre = Path(norm_pre).resolve()
        except (OSError, ValueError):
            return False
        if prefix.endswith(("/", "\\")) or p_pre.is_dir():
            return p_val.is_relative_to(p_pre)
        return str(p_val).startswith(str(p_pre))
    return value.startswith(prefix)


def _parse_constraint_path(path: str) -> tuple[tuple[str, int], ...]:
    """Parses and validates an ArgConstraint `path` (e.g. 'observations[].contents', 'matrix[][].v')."""
    if not isinstance(path, str) or not path:
        raise ValueError("path must be a non-empty str")
    if path.startswith(".") or path.endswith(".") or ".." in path:
        raise ValueError(f"invalid path syntax: {path!r}")
    segments: list[tuple[str, int]] = []
    for raw_seg in path.split("."):
        if not raw_seg:
            raise ValueError(f"empty segment in path: {path!r}")
        list_depth = 0
        key = raw_seg
        while key.endswith("[]"):
            list_depth += 1
            key = key[:-2]
        if "[" in key or "]" in key:
            raise ValueError(f"invalid bracket syntax in path segment: {raw_seg!r}")
        if not key and list_depth == 0:
            raise ValueError(f"empty segment in path: {path!r}")
        segments.append((key, list_depth))
    return tuple(segments)


def _extract_path_leaves(value: Any, path: str) -> tuple[list[Any], str | None]:
    """Traverses `value` along `path`, returning `(leaves, error)`.

    Missing keys pass (branch skipped) unless `path_required=True`;
    intermediate type mismatches fail closed.
    """
    segments = _parse_constraint_path(path)
    current: list[Any] = [value]
    for key, list_depth in segments:
        nxt: list[Any] = []
        for item in current:
            target = item
            if key:
                if not isinstance(target, Mapping):
                    return [], f"path {path!r}: expected object before {key!r}, got {type(target).__name__}"
                if key not in target:
                    continue
                target = target[key]
            if list_depth > 0:
                layer: list[Any] = [target]
                for depth_idx in range(list_depth):
                    expanded: list[Any] = []
                    for elem in layer:
                        if not isinstance(elem, list):
                            brackets = "[]" * (depth_idx + 1)
                            return [], f"path {path!r}: expected list at {key + brackets!r}, got {type(elem).__name__}"
                        expanded.extend(elem)
                    layer = expanded
                nxt.extend(layer)
            else:
                nxt.append(target)
        current = nxt
        if not current:
            return [], None
    return current, None


@dataclass(frozen=True)
class ArgConstraint:
    """Deterministic structural constraint on a single tool argument."""

    allowed_values: tuple[Any, ...] | None = None
    allowed_prefixes: tuple[str, ...] | None = None
    allowed_suffixes: tuple[str, ...] | None = None
    min_value: int | float | None = None
    max_value: int | float | None = None
    exclusive_min: int | float | None = None
    exclusive_max: int | float | None = None
    min_length: int | None = None
    max_length: int | None = None
    min_items: int | None = None
    max_items: int | None = None
    value_types: tuple[str, ...] | None = None
    regex_patterns: tuple[str, ...] | None = None
    required: bool = False
    path: str | None = None
    path_required: bool = False

    def __post_init__(self) -> None:
        """Fail fast at construction: invalid types or dangerous regex
        shapes raise ValueError here, never at decision time."""
        if not isinstance(self.path_required, bool):
            raise ValueError("path_required must be bool")
        if self.path_required and self.path is None:
            raise ValueError("path_required=True requires path to be set")
        if self.path is not None:
            _parse_constraint_path(self.path)
        if (self.min_items is not None or self.max_items is not None) and self.value_types is not None:
            if "array" not in self.value_types:
                raise ValueError(
                    "min_items/max_items cannot be combined with value_types that exclude 'array'"
                )
        if self.allowed_values is not None:
            for item in self.allowed_values:
                try:
                    canonical_json(item)
                except CanonicalizationError as exc:
                    raise ValueError(f"allowed_values contains non-canonical value: {exc}") from exc
        for bound, label in (
            (self.min_value, "min_value"),
            (self.max_value, "max_value"),
            (self.exclusive_min, "exclusive_min"),
            (self.exclusive_max, "exclusive_max"),
        ):
            if bound is not None:
                if isinstance(bound, bool) or not isinstance(bound, (int, float)):
                    raise ValueError(f"{label} must be int or float, got {type(bound).__name__}")
                if isinstance(bound, float) and not math.isfinite(bound):
                    raise ValueError(f"{label} must be finite (NaN/Infinity rejected)")
        for count_bound, label in (
            (self.min_length, "min_length"),
            (self.max_length, "max_length"),
            (self.min_items, "min_items"),
            (self.max_items, "max_items"),
        ):
            if count_bound is not None:
                if isinstance(count_bound, bool) or not isinstance(count_bound, int) or count_bound < 0:
                    raise ValueError(f"{label} must be a non-negative int, got {count_bound!r}")
        if self.value_types is not None:
            if not all(isinstance(t, str) and t in _JSON_SCHEMA_TYPES for t in self.value_types):
                raise ValueError(f"value_types must contain only valid JSON Schema types: {sorted(_JSON_SCHEMA_TYPES)}")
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
        if self.path is not None:
            leaves, err = _extract_path_leaves(value, self.path)
            if err is not None:
                return err
            if self.path_required and not leaves:
                return f"path {self.path!r}: required path yielded no values"
            for leaf in leaves:
                leaf_err = self._validate_leaf(leaf)
                if leaf_err is not None:
                    return f"path {self.path!r}: {leaf_err}"
            return None
        return self._validate_leaf(value)

    def _validate_leaf(self, value: Any) -> str | None:
        if self.value_types is not None:
            if not any(_matches_json_type(value, t) for t in self.value_types):
                return f"value type {type(value).__name__} not in allowed value_types {list(self.value_types)}"

        if self.allowed_values is not None:
            if not any(
                type(value) is type(allowed) and value == allowed
                for allowed in self.allowed_values
            ):
                return "value not in allowed_values"

        if self.allowed_prefixes is not None:
            if not isinstance(value, str) or not any(
                _prefix_matches(value, p) for p in self.allowed_prefixes
            ):
                return "string does not match allowed_prefixes"

        if self.allowed_suffixes is not None:
            if not isinstance(value, str) or not any(
                value.endswith(s) for s in self.allowed_suffixes
            ):
                return "string does not match allowed_suffixes"

        if self.min_length is not None or self.max_length is not None:
            if not isinstance(value, str):
                return "length bound requires string"
            if self.min_length is not None and len(value) < self.min_length:
                return f"string length {len(value)} < min_length {self.min_length}"
            if self.max_length is not None and len(value) > self.max_length:
                return f"string length {len(value)} > max_length {self.max_length}"

        if self.min_items is not None or self.max_items is not None:
            if not isinstance(value, list):
                return "items bound requires list"
            if self.min_items is not None and len(value) < self.min_items:
                return f"list length {len(value)} < min_items {self.min_items}"
            if self.max_items is not None and len(value) > self.max_items:
                return f"list length {len(value)} > max_items {self.max_items}"

        if (
            self.min_value is not None
            or self.max_value is not None
            or self.exclusive_min is not None
            or self.exclusive_max is not None
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return "numeric bound requires int or float"
            if isinstance(value, float) and not math.isfinite(value):
                return "non-finite float rejected"
            if self.min_value is not None and value < self.min_value:
                return f"value {value} < min_value {self.min_value}"
            if self.max_value is not None and value > self.max_value:
                return f"value {value} > max_value {self.max_value}"
            if self.exclusive_min is not None and value <= self.exclusive_min:
                return f"value {value} <= exclusive_min {self.exclusive_min}"
            if self.exclusive_max is not None and value >= self.exclusive_max:
                return f"value {value} >= exclusive_max {self.exclusive_max}"

        if self.regex_patterns is not None:
            if not isinstance(value, str):
                return "regex_patterns requires string"
            if len(value) > MAX_REGEX_INPUT_LEN:
                return f"regex input length {len(value)} exceeds limit {MAX_REGEX_INPUT_LEN}"
            for pattern in self.regex_patterns:
                if _compile_pattern(pattern).fullmatch(value) is None:
                    return f"string failed regex pattern {pattern!r}"

        return None

    def compose(self, other: ArgConstraint) -> ArgConstraint:
        """Monotone meet: every value accepted by the result is accepted by BOTH."""
        if self.path != other.path:
            raise ValueError(f"cannot compose ArgConstraints with different paths: {self.path!r} vs {other.path!r}")
        if self.value_types is None:
            vtypes = other.value_types
        elif other.value_types is None:
            vtypes = self.value_types
        else:
            vtypes = tuple(t for t in self.value_types if t in other.value_types)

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

        mins = [x for x in (self.min_value, other.min_value) if x is not None]
        maxs = [x for x in (self.max_value, other.max_value) if x is not None]
        ex_mins = [x for x in (self.exclusive_min, other.exclusive_min) if x is not None]
        ex_maxs = [x for x in (self.exclusive_max, other.exclusive_max) if x is not None]
        min_lens = [x for x in (self.min_length, other.min_length) if x is not None]
        max_lens = [x for x in (self.max_length, other.max_length) if x is not None]
        min_its = [x for x in (self.min_items, other.min_items) if x is not None]
        max_its = [x for x in (self.max_items, other.max_items) if x is not None]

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
            min_value=max(mins) if mins else None,
            max_value=min(maxs) if maxs else None,
            exclusive_min=max(ex_mins) if ex_mins else None,
            exclusive_max=min(ex_maxs) if ex_maxs else None,
            min_length=max(min_lens) if min_lens else None,
            max_length=min(max_lens) if max_lens else None,
            min_items=max(min_its) if min_its else None,
            max_items=min(max_its) if max_its else None,
            value_types=vtypes,
            regex_patterns=pats,
            required=self.required or other.required,
            path=self.path,
            path_required=self.path_required or other.path_required,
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
        if self.exclusive_min is not None:
            out["exclusive_min"] = self.exclusive_min
        if self.exclusive_max is not None:
            out["exclusive_max"] = self.exclusive_max
        if self.min_length is not None:
            out["min_length"] = self.min_length
        if self.max_length is not None:
            out["max_length"] = self.max_length
        if self.min_items is not None:
            out["min_items"] = self.min_items
        if self.max_items is not None:
            out["max_items"] = self.max_items
        if self.value_types is not None:
            out["value_types"] = list(self.value_types)
        if self.regex_patterns is not None:
            out["regex_patterns"] = list(self.regex_patterns)
        if self.required:
            out["required"] = True
        if self.path is not None:
            out["path"] = self.path
        if self.path_required:
            out["path_required"] = True
        return out

    _ALLOWED_KEYS: frozenset[str] = frozenset({
        "allowed_values",
        "allowed_prefixes",
        "allowed_suffixes",
        "min_value",
        "max_value",
        "exclusive_min",
        "exclusive_max",
        "min_length",
        "max_length",
        "min_items",
        "max_items",
        "value_types",
        "regex_patterns",
        "required",
        "path",
        "path_required",
    })

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ArgConstraint:
        if not isinstance(data, Mapping):
            raise ValueError("arg constraint must be an object")
        unknown = set(data.keys()) - cls._ALLOWED_KEYS
        if unknown:
            raise ValueError(f"unknown ArgConstraint key(s): {sorted(unknown)}")
        if "allowed_values" in data and not isinstance(data["allowed_values"], list):
            raise ValueError("allowed_values must be a list")
        for key in ("allowed_prefixes", "allowed_suffixes", "regex_patterns", "value_types"):
            if key in data:
                if not isinstance(data[key], list) or not all(
                    isinstance(x, str) for x in data[key]
                ):
                    raise ValueError(f"{key} must be a list of str")
        if "required" in data and not isinstance(data["required"], bool):
            raise ValueError("required must be bool")
        if "path" in data and data["path"] is not None and not isinstance(data["path"], str):
            raise ValueError("path must be str")
        if "path_required" in data and not isinstance(data["path_required"], bool):
            raise ValueError("path_required must be bool")
        return cls(
            allowed_values=tuple(data["allowed_values"]) if "allowed_values" in data else None,
            allowed_prefixes=tuple(data["allowed_prefixes"]) if "allowed_prefixes" in data else None,
            allowed_suffixes=tuple(data["allowed_suffixes"]) if "allowed_suffixes" in data else None,
            min_value=data.get("min_value"),
            max_value=data.get("max_value"),
            exclusive_min=data.get("exclusive_min"),
            exclusive_max=data.get("exclusive_max"),
            min_length=data.get("min_length"),
            max_length=data.get("max_length"),
            min_items=data.get("min_items"),
            max_items=data.get("max_items"),
            value_types=tuple(data["value_types"]) if "value_types" in data else None,
            regex_patterns=tuple(data["regex_patterns"]) if "regex_patterns" in data else None,
            required=bool(data.get("required", False)),
            path=data.get("path"),
            path_required=bool(data.get("path_required", False)),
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
    strict_args_tools: frozenset[str] = field(default_factory=frozenset)

    _ALLOWED_JSON_KEYS: frozenset[str] = frozenset({
        "deny_all",
        "denylist",
        "allowlist",
        "arg_constraints",
        "human_gate_tools",
        "max_payload_bytes",
        "strict_args_tools",
    })

    def __post_init__(self) -> None:
        if not isinstance(self.deny_all, bool):
            raise ValueError("deny_all must be bool")
        for attr in ("denylist", "allowlist", "human_gate_tools", "strict_args_tools"):
            val = getattr(self, attr)
            if isinstance(val, (str, bytes)):
                raise ValueError(f"{attr} must be an iterable of str, not {type(val).__name__}")
            if not isinstance(val, frozenset):
                try:
                    coerced = frozenset(val)
                except TypeError as exc:
                    raise ValueError(f"{attr} must be an iterable of str") from exc
                if not all(isinstance(x, str) for x in coerced):
                    raise ValueError(f"{attr} must contain only str")
                object.__setattr__(self, attr, coerced)
            elif not all(isinstance(x, str) for x in val):
                raise ValueError(f"{attr} must contain only str")
        if (
            isinstance(self.max_payload_bytes, bool)
            or not isinstance(self.max_payload_bytes, int)
            or self.max_payload_bytes <= 0
        ):
            raise ValueError("max_payload_bytes must be a positive int")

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
            strict_args_tools=self.strict_args_tools | other.strict_args_tools,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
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
        if self.strict_args_tools:
            out["strict_args_tools"] = sorted(self.strict_args_tools)
        return out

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
        unknown = set(data.keys()) - cls._ALLOWED_JSON_KEYS
        if unknown:
            raise ValueError(f"unknown policy key(s): {sorted(unknown)}")
        if not isinstance(data.get("deny_all", False), bool):
            raise ValueError("deny_all must be bool")
        for key in ("denylist", "allowlist", "human_gate_tools", "strict_args_tools"):
            v = data.get(key, [])
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ValueError(f"{key} must be a list of str")
        max_payload = data.get("max_payload_bytes", 1_048_576)
        if isinstance(max_payload, bool) or not isinstance(max_payload, int) or max_payload <= 0:
            raise ValueError("max_payload_bytes must be a positive int")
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
            strict_args_tools=frozenset(data.get("strict_args_tools", [])),
        )


@dataclass(frozen=True)
class Decision:
    """Auditable decision emitted by `GateEngine.evaluate`."""

    allowed: bool
    reason_code: ReasonCode
    detail: str
    policy_digest: str
    args_digest: str
    sanitized_args: dict[str, Any] | None = None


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
        cleaned_args: dict[str, Any] | None = None
        if isinstance(arguments, Mapping):
            raw_clean = {k: v for k, v in arguments.items() if k != APPROVAL_SMUGGLE_KEY}
            try:
                cleaned_args = copy.deepcopy(raw_clean)
            except Exception:
                cleaned_args = raw_clean

        # Stage 1: deny_all kill-switch
        if self.policy.deny_all:
            return Decision(
                allowed=False,
                reason_code=ReasonCode.DENY_ALL_ACTIVE,
                detail="policy deny_all is active",
                policy_digest=self._policy_digest,
                args_digest="",
                sanitized_args=cleaned_args,
            )

        # Stage 2: denylist
        if not isinstance(tool_name, str) or not tool_name:
            return Decision(
                allowed=False,
                reason_code=ReasonCode.INVALID_ARGUMENTS,
                detail="tool_name must be a non-empty string",
                policy_digest=self._policy_digest,
                args_digest="",
                sanitized_args=cleaned_args,
            )
        if tool_name in self.policy.denylist:
            return Decision(
                allowed=False,
                reason_code=ReasonCode.TOOL_DENYLISTED,
                detail=f"tool {tool_name!r} is explicitly denylisted",
                policy_digest=self._policy_digest,
                args_digest="",
                sanitized_args=cleaned_args,
            )

        # Stage 3: allowlist (fail-closed if empty or absent)
        if tool_name not in self.policy.allowlist:
            return Decision(
                allowed=False,
                reason_code=ReasonCode.TOOL_NOT_ALLOWLISTED,
                detail=f"tool {tool_name!r} is not in allowlist",
                policy_digest=self._policy_digest,
                args_digest="",
                sanitized_args=cleaned_args,
            )

        # Stage 4: canonicalization, payload cap, and approval-key smuggling strip
        if not isinstance(arguments, Mapping):
            return Decision(
                allowed=False,
                reason_code=ReasonCode.INVALID_ARGUMENTS,
                detail="arguments must be a JSON object mapping",
                policy_digest=self._policy_digest,
                args_digest="",
                sanitized_args=cleaned_args,
            )
        assert cleaned_args is not None
        try:
            canon = canonical_json(cleaned_args)
        except CanonicalizationError as exc:
            return Decision(
                allowed=False,
                reason_code=ReasonCode.INVALID_ARGUMENTS,
                detail=f"canonicalization failed: {exc}",
                policy_digest=self._policy_digest,
                args_digest="",
                sanitized_args=cleaned_args,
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
                sanitized_args=cleaned_args,
            )

        # Stage 5a: per-argument constraints (+ additionalProperties=false when in strict_args_tools)
        tool_constraints = self.policy.arg_constraints.get(tool_name, {})
        if tool_name in self.policy.strict_args_tools:
            extra_keys = sorted(set(cleaned_args.keys()) - set(tool_constraints.keys()))
            if extra_keys:
                return Decision(
                    allowed=False,
                    reason_code=ReasonCode.ARG_POLICY_VIOLATION,
                    detail=f"unexpected argument(s) rejected (additionalProperties=false): {extra_keys}",
                    policy_digest=self._policy_digest,
                    args_digest=args_digest,
                    sanitized_args=cleaned_args,
                )
        for arg_name, constraint in tool_constraints.items():
            if arg_name not in cleaned_args:
                if constraint.required:
                    return Decision(
                        allowed=False,
                        reason_code=ReasonCode.ARG_POLICY_VIOLATION,
                        detail=f"required argument {arg_name!r} missing",
                        policy_digest=self._policy_digest,
                        args_digest=args_digest,
                        sanitized_args=cleaned_args,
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
                    sanitized_args=cleaned_args,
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
                    sanitized_args=cleaned_args,
                )
            if not isinstance(approval_token, str):
                return Decision(
                    allowed=False,
                    reason_code=ReasonCode.HUMAN_GATE_INVALID,
                    detail=f"approval_token must be str, got {type(approval_token).__name__}",
                    policy_digest=self._policy_digest,
                    args_digest=args_digest,
                    sanitized_args=cleaned_args,
                )
            if self._approval_verifier is None:
                return Decision(
                    allowed=False,
                    reason_code=ReasonCode.HUMAN_GATE_INVALID,
                    detail="human_gate tool has no approval_verifier configured (fail-closed)",
                    policy_digest=self._policy_digest,
                    args_digest=args_digest,
                    sanitized_args=cleaned_args,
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
                    sanitized_args=cleaned_args,
                )
            if not verified:
                return Decision(
                    allowed=False,
                    reason_code=ReasonCode.HUMAN_GATE_INVALID,
                    detail="human approval token did not verify for (tool_name, args_digest)",
                    policy_digest=self._policy_digest,
                    args_digest=args_digest,
                    sanitized_args=cleaned_args,
                )

        return Decision(
            allowed=True,
            reason_code=ReasonCode.ALLOWED,
            detail="all 5 policy stages satisfied",
            policy_digest=self._policy_digest,
            args_digest=args_digest,
            sanitized_args=cleaned_args,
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


class DefinitionChangedError(ValueError):
    """Fail-closed TOCTOU error raised when a tool's live definition diverges from its pin (BF-33)."""

    def __init__(
        self,
        tool: str,
        reason: str,
        expected: str = "",
        actual: str = "",
    ) -> None:
        self.tool = tool
        self.reason = reason
        self.expected = expected
        self.actual = actual
        super().__init__(
            f"DEFINITION_CHANGED tool={tool} reason={reason} "
            f"expected={expected} actual={actual}"
        )


def definition_digest(tool: Mapping[str, Any]) -> str:
    """Computes a canonical SHA-256 digest over `(name, description, inputSchema)` (BF-33)."""
    if not isinstance(tool, Mapping):
        raise ValueError("tool definition must be a mapping")
    name = tool.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError("tool definition missing non-empty 'name'")
    payload = {
        "name": name,
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
    }
    return sha256_canonical(payload)


class ToolPinGuard:
    """Fail-closed client-side TOCTOU pin guard (BF-33 reference fix).

    Pins each tool's canonical `definition_digest` at session connect and
    re-verifies against a fresh `tools/list` before every call. Any mismatch,
    missing tool, or re-list failure raises `DefinitionChangedError`.
    """

    def __init__(self, pins: Mapping[str, str]) -> None:
        self._pins: dict[str, str] = dict(pins)

    @classmethod
    def from_tools(cls, tools: list[Mapping[str, Any]]) -> ToolPinGuard:
        if not isinstance(tools, (list, tuple)):
            raise ValueError("tools must be a list of tool definitions")
        pins: dict[str, str] = {}
        for pos, entry in enumerate(tools):
            if not isinstance(entry, Mapping):
                raise ValueError(f"tools[{pos}] is not an object")
            name = entry.get("name")
            if not isinstance(name, str) or not name:
                raise ValueError(f"tools[{pos}] missing non-empty 'name'")
            if name in pins:
                raise ValueError(f"duplicate tool name in pin list: {name!r}")
            pins[name] = definition_digest(entry)
        return cls(pins)

    @property
    def pinned_digests(self) -> dict[str, str]:
        return dict(self._pins)

    def verify_before_call(
        self,
        tool_name: str,
        relist_fn: Callable[[], list[Mapping[str, Any]]],
    ) -> str:
        if tool_name not in self._pins:
            raise DefinitionChangedError(tool_name, "tool_not_pinned")
        expected = self._pins[tool_name]
        try:
            live_tools = relist_fn()
            if not isinstance(live_tools, (list, tuple)):
                raise ValueError("relist_fn did not return a list")
            live_by_name: dict[str, str] = {}
            for entry in live_tools:
                if not isinstance(entry, Mapping):
                    raise ValueError("non-object tool entry in live list")
                nm = entry.get("name")
                if not isinstance(nm, str) or not nm:
                    raise ValueError("missing tool name in live list")
                if nm in live_by_name:
                    raise ValueError(f"duplicate live tool name: {nm!r}")
                live_by_name[nm] = definition_digest(entry)
        except DefinitionChangedError:
            raise
        except Exception as exc:
            raise DefinitionChangedError(
                tool_name, "relist_failed", expected=expected, actual=type(exc).__name__
            ) from exc

        if tool_name not in live_by_name:
            raise DefinitionChangedError(
                tool_name, "tool_removed", expected=expected, actual=""
            )
        actual = live_by_name[tool_name]
        if actual != expected:
            raise DefinitionChangedError(
                tool_name, "definition_changed", expected=expected, actual=actual
            )
        return actual

