#!/usr/bin/env python3
"""sektron-mcp: Black-box MCP adversarial & intake harness (stdlib only).

Supports:
  1. Intake mode (`--cmd "<stdio command>"`): inventory any MCP server directly,
     extract real JSON Schema keywords (excluding property names), optionally pin
     and verify list parity through `cleat`, and emit a Markdown + JSON report.
  2. Manifest mode (`--manifest servers.json --fail-on-change`): replay curated
     probe batteries and exit non-zero on any verdict drift or pin failure.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCHEMA_MAP_CONTAINERS = (
    "properties",
    "patternProperties",
    "$defs",
    "definitions",
    "dependentSchemas",
)
SCHEMA_SUB_NODES = (
    "items",
    "additionalProperties",
    "additionalItems",
    "contains",
    "not",
    "if",
    "then",
    "else",
    "propertyNames",
)
SCHEMA_SUB_LISTS = ("allOf", "anyOf", "oneOf", "prefixItems")

# A single JSON-RPC line larger than this is never a legitimate MCP message
# (a tools/list response with hundreds of tools is ~100 KiB); a server
# streaming an endless line without "\n" used to grow the read buffer
# unboundedly until the deadline (measured: 13.7 -> 55.9 MB in 5 s).
MAX_LINE_BYTES = 4 * 1024 * 1024


class McpProc:
    def __init__(self, argv: list[str], env: dict[str, str] | None = None, timeout: float = 30.0):
        self.p = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        self.buf = b""
        self.timeout = timeout
        self._id = 0
        self.pagination_truncated = False

    def send(self, obj: dict[str, Any]) -> None:
        assert self.p.stdin is not None
        self.p.stdin.write((json.dumps(obj) + "\n").encode("utf-8"))
        self.p.stdin.flush()

    def _readline(self, deadline: float) -> str:
        assert self.p.stdout is not None
        fd = self.p.stdout.fileno()
        while b"\n" not in self.buf:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError("MCP server timed out")
            r, _, _ = select.select([fd], [], [], remaining)
            if not r:
                raise TimeoutError("MCP server timed out")
            chunk = self.p.stdout.read1(65536)
            if not chunk:
                raise EOFError("MCP server closed stdout")
            self.buf += chunk
            if len(self.buf) > MAX_LINE_BYTES:
                self._drain_oversized_line(fd, deadline)
                raise ValueError(
                    f"MCP line exceeded {MAX_LINE_BYTES} bytes without newline"
                )
        line, self.buf = self.buf.split(b"\n", 1)
        return line.decode("utf-8", "replace")

    def _drain_oversized_line(self, fd: int, deadline: float) -> None:
        """Discards the tail of an oversized JSON-RPC line so the next call
        is not poisoned by leftover bytes (M3, BF-01), while keeping a strict
        time/byte ceiling against endless no-newline streams."""
        assert self.p.stdout is not None
        nl_idx = self.buf.find(b"\n")
        if nl_idx != -1:
            self.buf = self.buf[nl_idx + 1 :]
            return
        self.buf = b""
        drain_deadline = min(deadline, time.time() + 0.5)
        drained = 0
        max_drain = MAX_LINE_BYTES * 2
        while drained < max_drain:
            remaining = drain_deadline - time.time()
            if remaining <= 0:
                return
            r, _, _ = select.select([fd], [], [], remaining)
            if not r:
                return
            chunk = self.p.stdout.read1(65536)
            if not chunk:
                return
            nl_idx = chunk.find(b"\n")
            if nl_idx != -1:
                self.buf = chunk[nl_idx + 1 :]
                return
            drained += len(chunk)

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float | None = None) -> dict[str, Any]:
        self._id += 1
        rid = self._id
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        deadline = time.time() + (timeout or self.timeout)
        while True:
            obj = json.loads(self._readline(deadline))
            if not isinstance(obj, dict):
                # A JSON array / string / number is not a JSON-RPC message.
                # Before this check it raised an opaque AttributeError on
                # .get("id"); now it is a named, fail-closed error.
                raise ValueError(f"non-object JSON-RPC message: {type(obj).__name__}")
            if obj.get("id") == rid:
                return obj

    def initialize(self) -> dict[str, Any]:
        res = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "sektron-mcp", "version": "0.1.5"},
            },
        )
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return res

    def list_all_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor = None
        pages = 0
        while True:
            r = self.request("tools/list", {"cursor": cursor} if cursor else {})
            res = r.get("result") or {}
            tools.extend(res.get("tools") or [])
            pages += 1
            cursor = res.get("nextCursor")
            if not cursor:
                return tools
            if pages > 50:
                # Bounded loop, but the inventory is INCOMPLETE: flag it
                # instead of reporting a partial list as the whole truth.
                self.pagination_truncated = True
                return tools

    def call(self, name: str, args: dict[str, Any], timeout: float | None = None) -> dict[str, Any]:
        return self.request("tools/call", {"name": name, "arguments": args}, timeout=timeout)

    def close(self) -> None:
        try:
            if self.p.stdin:
                self.p.stdin.close()
        except Exception:
            pass
        try:
            self.p.wait(timeout=3)
        except Exception:
            self.p.kill()
            try:
                self.p.wait(timeout=2)
            except Exception:
                pass
        try:
            if self.p.stdout:
                self.p.stdout.close()
        except Exception:
            pass


def classify_verdict(resp: dict[str, Any] | None) -> str:
    if resp is None:
        return "no_response"
    err = resp.get("error")
    if err:
        if not isinstance(err, dict):
            return "jsonrpc_error"
        msg = err.get("message") or ""
        if not isinstance(msg, str):
            return "jsonrpc_error"
        return "cleat_deny" if "CLEAT DENY" in msg else "jsonrpc_error"
    res = resp.get("result")
    if not isinstance(res, dict):
        return "server_error"
    return "server_error" if res.get("isError") else "ok"


GATE_EXPRESSIBLE_KEYWORDS = frozenset(
    {
        "type",
        "required",
        "enum",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "pattern",
        "additionalProperties",
    }
)
GATE_STRUCTURAL_META_KEYWORDS = frozenset(
    {"$schema", "$id", "title", "description", "default", "examples", "properties"}
)


def collect_schema_keywords(schema: Any, out: set[str], max_depth: int = 64) -> bool:
    """Collects actual JSON Schema keywords iteratively with a depth cap (BF-27).

    Returns `True` if any sub-schema was truncated at `max_depth`.
    """
    truncated = False
    stack: list[tuple[Any, int]] = [(schema, 0)]
    while stack:
        node, depth = stack.pop()
        if not isinstance(node, dict) or depth > max_depth:
            continue
        for k, v in node.items():
            out.add(k)
            if depth >= max_depth:
                if (
                    (k in SCHEMA_MAP_CONTAINERS and isinstance(v, dict) and v)
                    or (k in SCHEMA_SUB_NODES and ((isinstance(v, dict) and v) or (isinstance(v, list) and v)))
                    or (k in SCHEMA_SUB_LISTS and isinstance(v, list) and v)
                ):
                    truncated = True
                continue
            if k in SCHEMA_MAP_CONTAINERS and isinstance(v, dict):
                for sub in v.values():
                    stack.append((sub, depth + 1))
            elif k in SCHEMA_SUB_NODES:
                if isinstance(v, dict):
                    stack.append((v, depth + 1))
                elif isinstance(v, list):
                    for sub in v:
                        stack.append((sub, depth + 1))
            elif k in SCHEMA_SUB_LISTS and isinstance(v, list):
                for sub in v:
                    stack.append((sub, depth + 1))
    return truncated


def summarize_schema_coverage(tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts constraint keywords expressible by `sektron-gate` vs. gaps (M4, BF-14)."""
    expressible = 0
    gaps = 0
    gap_keywords: set[str] = set()
    for tool in tools:
        kws: set[str] = set()
        collect_schema_keywords(tool.get("inputSchema") or {}, kws)
        for kw in kws:
            if kw in GATE_STRUCTURAL_META_KEYWORDS:
                continue
            if kw in GATE_EXPRESSIBLE_KEYWORDS:
                expressible += 1
            else:
                gaps += 1
                gap_keywords.add(kw)
    return {
        "expressible": expressible,
        "gaps": gaps,
        "total": expressible + gaps,
        "gap_keywords": sorted(gap_keywords),
    }


def evaluate_server(
    spec: dict[str, Any],
    *,
    cleat: str | None,
    work_dir: Path,
    pin_timeout_secs: int = 20,
) -> dict[str, Any]:
    name = spec["name"]
    if (
        not isinstance(name, str)
        or not name
        or name in (".", "..")
        or "/" in name
        or "\\" in name
        or "\x00" in name
        or any(ord(ch) < 32 for ch in name)
        or Path(name).name != name
    ):
        raise ValueError(f"invalid server name (path traversal rejected): {name!r}")
    argv = list(spec["argv"])
    env = dict(os.environ)
    for k, v in (spec.get("env") or {}).items():
        env[k] = str(v)

    out: dict[str, Any] = {
        "name": name,
        "command": " ".join(argv),
        "probes": [],
        "errors": [],
    }

    # 1. Direct inventory
    proc: McpProc | None = None
    try:
        proc = McpProc(argv, env=env)
        init = proc.initialize()
        init_res = init.get("result")
        init_res = init_res if isinstance(init_res, dict) else {}
        proto = init_res.get("protocolVersion")
        if proto != "2024-11-05":
            out["errors"].append(
                f"unexpected protocolVersion: {proto!r} (expected '2024-11-05')"
            )
        tools = proc.list_all_tools()
        if proc.pagination_truncated:
            out["errors"].append(
                "tools/list pagination truncated at 50 pages (inventory incomplete)"
            )
        valid_tools: list[dict[str, Any]] = []
        for idx, t in enumerate(tools):
            if not isinstance(t, dict) or not isinstance(t.get("name"), str) or not t.get("name"):
                out["errors"].append(f"malformed tool entry at index {idx}")
                continue
            valid_tools.append(t)
        names = [t["name"] for t in valid_tools]
        dupes = sorted({n for n in names if names.count(n) > 1})
        if dupes:
            out["errors"].append(f"duplicate tool names in inventory: {dupes}")
        srv_info = init_res.get("serverInfo")
        out["server_version"] = srv_info.get("version", "?") if isinstance(srv_info, dict) else "?"
        out["tools"] = len(valid_tools)
        out["tool_names"] = sorted(names)
        kws: set[str] = set()
        kw_truncated = False
        for t in valid_tools:
            if collect_schema_keywords(t.get("inputSchema") or {}, kws):
                kw_truncated = True
        out["schema_keywords"] = sorted(kws)
        out["schema_keywords_truncated"] = kw_truncated
        out["schema_coverage"] = summarize_schema_coverage(valid_tools)
    except Exception as exc:
        out["errors"].append(f"direct inventory failed: {type(exc).__name__}: {exc}")
        return out
    finally:
        if proc is not None:
            proc.close()

    # 2. Optional proxy pin & probes via cleat
    if not cleat:
        out["pin"] = "skipped_no_cleat"
        out["list_match"] = None
        return out

    work_dir.mkdir(parents=True, exist_ok=True)
    lock = work_dir / f"lock_{name}.json"
    audit = work_dir / f"audit_{name}.jsonl"
    for f in (lock, audit):
        if f.exists():
            f.unlink()

    pin_env = dict(env)
    pin_env.setdefault("CLEAT_REQUEST_TIMEOUT_SECS", str(pin_timeout_secs))
    pin = subprocess.run(
        [cleat, "pin", "--output", str(lock), "--"] + argv,
        capture_output=True,
        text=True,
        env=pin_env,
        timeout=120,
    )
    out["pin"] = "ok" if pin.returncode == 0 and lock.exists() else "fail"
    if out["pin"] != "ok":
        out["errors"].append("cleat pin failed: " + (pin.stderr or "")[-200:])
        return out

    proxy_argv = [cleat, "run", "--lock", str(lock), "--audit-log", str(audit), "--"] + argv
    proxy_proc: McpProc | None = None
    try:
        proxy_proc = McpProc(proxy_argv, env=env)
        proxy_proc.initialize()
        proxied = proxy_proc.list_all_tools()
        proxied_names = [t["name"] for t in proxied if isinstance(t, dict) and isinstance(t.get("name"), str)]
        out["list_match"] = sorted(proxied_names) == out["tool_names"]
        for probe in spec.get("probes", []):
            t0 = time.time()
            try:
                resp = proxy_proc.call(probe["tool"], probe.get("args") or {}, timeout=probe.get("timeout", 30))
                v = classify_verdict(resp)
            except TimeoutError:
                v = "timeout"
            except Exception as exc:
                v = f"driver_{type(exc).__name__}"
            expect = probe.get("expect", "ok")
            out["probes"].append(
                {
                    "label": probe["label"],
                    "verdict": v,
                    "expect": expect,
                    "changed": v != expect,
                    "secs": round(time.time() - t0, 2),
                }
            )
    except Exception as exc:
        out["errors"].append(f"proxy run failed: {type(exc).__name__}: {exc}")
    finally:
        if proxy_proc is not None:
            proxy_proc.close()

    return out


def _md_escape(val: Any) -> str:
    """Escapes server-controlled text for Markdown tables/lines (L-04, BF-16)."""
    s = str(val)
    s = s.replace("\r", " ").replace("\n", " ")
    s = "".join(" " if (ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F) else ch for ch in s)
    s = (
        s.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "\\`")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("[", "\\[")
        .replace("]", "\\]")
    )
    return s


def _md_code(val: Any) -> str:
    """Formats a server-controlled token safely inside a Markdown inline code span (L-04)."""
    s = str(val).replace("\r", " ").replace("\n", " ")
    s = "".join(" " if (ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F) else ch for ch in s)
    s = s.replace("\\", "\\\\").replace("`", "'").replace("|", "\\|")
    return f"`{s}`"


def render_markdown(results: list[dict[str, Any]]) -> str:
    lines = [
        "# sektron-mcp — Black-Box MCP Assessment Report",
        "",
        f"Generated on {time.strftime('%Y-%m-%d')} by `tools/sektron-mcp/sektron_mcp.py`.",
        "",
        "| Server | Version | Tools | Pin | List match | Probes | Changed |",
        "| :--- | :--- | ---: | :---: | :---: | :--- | :---: |",
    ]
    for r in results:
        chg = sum(1 for p in r["probes"] if p.get("changed"))
        ok = sum(1 for p in r["probes"] if not p.get("changed"))
        lm = "yes" if r.get("list_match") is True else ("—" if r.get("list_match") is None else "NO")
        lines.append(
            f"| {_md_escape(r['name'])} | {_md_escape(r.get('server_version', '?'))} | {r.get('tools', '—')} | "
            f"{_md_escape(r.get('pin', '—'))} | {lm} | {ok}/{len(r['probes'])} as expected | {chg} |"
        )
    for r in results:
        lines.extend(["", f"## {_md_escape(r['name'])}"])
        if r.get("schema_keywords"):
            kw_rendered = ", ".join(_md_code(k) for k in r["schema_keywords"])
            trunc_note = " *(truncated at depth 64)*" if r.get("schema_keywords_truncated") else ""
            lines.append(f"JSON Schema keywords observed: {kw_rendered}{trunc_note}")
        cov = r.get("schema_coverage")
        if isinstance(cov, dict) and cov.get("total", 0) > 0:
            gap_note = ""
            if cov.get("gap_keywords"):
                gap_list = ", ".join(_md_code(k) for k in cov["gap_keywords"])
                gap_note = f" — unexpressed: {gap_list}"
            lines.append(
                f"Gate schema coverage: {cov['expressible']}/{cov['total']} constraint keywords "
                f"expressible ({cov['gaps']} gaps across {r.get('tools', 0)} tools){gap_note}"
            )
        for err in r["errors"]:
            lines.append(f"- ERROR: {_md_escape(err)}")
        if r["probes"]:
            lines.extend(["", "| Probe | Verdict | Expected | Time |", "| :--- | :--- | :--- | ---: |"])
            for p in r["probes"]:
                flag = " **CHANGED**" if p["changed"] else ""
                lines.append(
                    f"| {_md_escape(p['label'])} | {_md_code(p['verdict'])}{flag} | {_md_code(p['expect'])} | {p['secs']}s |"
                )
    lines.extend(
        [
            "",
            "## Honest Limits",
            "Black-box `stdio` assessment only. Checks structural pinning and schema keyword coverage; executes boundary probes only when declared in the manifest (`0/0` probes indicates inventory/pin only) and does not audit source code or semantic business logic.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="sektron-mcp black-box MCP harness")
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--cmd", help="Intake mode: command line to launch any stdio MCP server")
    group.add_argument("--manifest", help="Manifest mode: path to servers.json")
    ap.add_argument("--name", default="intake-server", help="Server label in --cmd mode")
    ap.add_argument("--cleat", default=os.environ.get("CLEAT") or shutil.which("cleat"))
    ap.add_argument("--pin-timeout", type=int, default=20)
    ap.add_argument("--out", default=None, help="Output Markdown report path")
    ap.add_argument("--fail-on-change", action="store_true")
    args = ap.parse_args()

    work_dir = Path(__file__).resolve().parent / ".work"
    if args.cmd:
        specs = [{"name": args.name, "argv": shlex.split(args.cmd), "probes": []}]
    else:
        try:
            manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        except FileNotFoundError:
            sys.exit(f"[sektron-mcp] FATAL: manifest file not found: {args.manifest}")
        except json.JSONDecodeError as exc:
            sys.exit(f"[sektron-mcp] FATAL: manifest is not valid JSON: {exc}")
        except RecursionError as exc:
            sys.exit(f"[sektron-mcp] FATAL: manifest exceeds maximum nesting depth: {exc}")
        except (OSError, UnicodeDecodeError) as exc:
            sys.exit(f"[sektron-mcp] FATAL: unable to read manifest: {exc}")
        raw_servers = manifest.get("servers") if isinstance(manifest, dict) else None
        if not isinstance(raw_servers, list):
            sys.exit("[sektron-mcp] FATAL: manifest must be an object with a 'servers' list")
        specs = []
        for pos, spec in enumerate(raw_servers):
            if not isinstance(spec, dict) or not isinstance(spec.get("name"), str) or not spec.get("name"):
                sys.exit(f"[sektron-mcp] FATAL: servers[{pos}] missing 'name'")
            argv = spec.get("argv")
            if not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
                sys.exit(
                    f"[sektron-mcp] FATAL: servers[{pos}] ({spec['name']!r}) missing "
                    f"'argv' (non-empty list of str)"
                )
            specs.append(spec)

    try:
        results = [
            evaluate_server(spec, cleat=args.cleat, work_dir=work_dir, pin_timeout_secs=args.pin_timeout)
            for spec in specs
        ]
    except ValueError as exc:
        sys.exit(f"[sektron-mcp] FATAL: {exc}")
    md = render_markdown(results)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(md, encoding="utf-8", newline="\n")
    else:
        print(md)

    changed = sum(1 for r in results for p in r["probes"] if p.get("changed"))
    failures = sum(1 for r in results if r["errors"] or r.get("pin") == "fail" or r.get("list_match") is False)
    if args.fail_on_change and (changed > 0 or failures > 0):
        sys.exit(1)


if __name__ == "__main__":
    main()
