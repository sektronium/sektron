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
        line, self.buf = self.buf.split(b"\n", 1)
        return line.decode("utf-8", "replace")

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
            if obj.get("id") == rid:
                return obj

    def initialize(self) -> dict[str, Any]:
        res = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "sektron-mcp", "version": "0.1.0"},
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
            if not cursor or pages > 50:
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
        msg = err.get("message") or ""
        return "cleat_deny" if "CLEAT DENY" in msg else "jsonrpc_error"
    res = resp.get("result") or {}
    return "server_error" if res.get("isError") else "ok"


def collect_schema_keywords(schema: Any, out: set[str]) -> None:
    """Collects actual JSON Schema keywords without leaking object property names."""
    if not isinstance(schema, dict):
        return
    for k, v in schema.items():
        out.add(k)
        if k in SCHEMA_MAP_CONTAINERS and isinstance(v, dict):
            for sub in v.values():
                collect_schema_keywords(sub, out)
        elif k in SCHEMA_SUB_NODES:
            if isinstance(v, dict):
                collect_schema_keywords(v, out)
            elif isinstance(v, list):
                for sub in v:
                    collect_schema_keywords(sub, out)
        elif k in SCHEMA_SUB_LISTS and isinstance(v, list):
            for sub in v:
                collect_schema_keywords(sub, out)


def evaluate_server(
    spec: dict[str, Any],
    *,
    cleat: str | None,
    work_dir: Path,
    pin_timeout_secs: int = 20,
) -> dict[str, Any]:
    name = spec["name"]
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
    try:
        proc = McpProc(argv, env=env)
        init = proc.initialize()
        tools = proc.list_all_tools()
        proc.close()
        out["server_version"] = (init.get("result") or {}).get("serverInfo", {}).get("version", "?")
        out["tools"] = len(tools)
        out["tool_names"] = sorted(t["name"] for t in tools)
        kws: set[str] = set()
        for t in tools:
            collect_schema_keywords(t.get("inputSchema") or {}, kws)
        out["schema_keywords"] = sorted(kws)
    except Exception as exc:
        out["errors"].append(f"direct inventory failed: {type(exc).__name__}: {exc}")
        return out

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
    try:
        proc = McpProc(proxy_argv, env=env)
        proc.initialize()
        proxied = proc.list_all_tools()
        out["list_match"] = sorted(t["name"] for t in proxied) == out["tool_names"]
        for probe in spec.get("probes", []):
            t0 = time.time()
            try:
                resp = proc.call(probe["tool"], probe.get("args") or {}, timeout=probe.get("timeout", 30))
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
        proc.close()
    except Exception as exc:
        out["errors"].append(f"proxy run failed: {type(exc).__name__}: {exc}")

    return out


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
            f"| {r['name']} | {r.get('server_version', '?')} | {r.get('tools', '—')} | "
            f"{r.get('pin', '—')} | {lm} | {ok}/{len(r['probes'])} as expected | {chg} |"
        )
    for r in results:
        lines.extend(["", f"## {r['name']}"])
        if r.get("schema_keywords"):
            lines.append(f"JSON Schema keywords observed: `{'`, `'.join(r['schema_keywords'])}`")
        for err in r["errors"]:
            lines.append(f"- ERROR: {err}")
        if r["probes"]:
            lines.extend(["", "| Probe | Verdict | Expected | Time |", "| :--- | :--- | :--- | ---: |"])
            for p in r["probes"]:
                flag = " **CHANGED**" if p["changed"] else ""
                lines.append(f"| {p['label']} | `{p['verdict']}`{flag} | `{p['expect']}` | {p['secs']}s |")
    lines.extend(
        [
            "",
            "## Honest Limits",
            "Black-box `stdio` assessment only. Checks structural pinning, schema keywords, and boundary enforcement; does not audit source code or semantic business logic.",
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
        specs = json.loads(Path(args.manifest).read_text(encoding="utf-8"))["servers"]

    results = [
        evaluate_server(spec, cleat=args.cleat, work_dir=work_dir, pin_timeout_secs=args.pin_timeout)
        for spec in specs
    ]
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
