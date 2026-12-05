"""Minimal stdlib-only MCP client with sektron-gate in front of every tools/call.

Targets sektron-gate 0.1.4 (`Decision.sanitized_args`, `ArgConstraint(path=...)`).
See TUTORIAL-MCP.md for the full walkthrough.

VERIFICATION STATUS: PENDING — the end-to-end verbatim run against the
installed sektron-gate 0.1.4 package has not been completed for this revision
(see the status note at the top of TUTORIAL-MCP.md). Expected outcome when it
runs: 4 ALLOW / 3 DENY, exit 0. Do not treat that as measured until the run
is done.

Usage (no repo clone needed):
    python -m venv venv && venv/bin/pip install sektron-gate==0.1.4
    venv/bin/python gated_client.py

The client creates ~/sektron-gate-demo/task_dir and seeds notes.txt itself.
Every tools/call is evaluated by the gate BEFORE it is sent to the server;
denied calls never reach the server. Allowed calls forward
decision.sanitized_args — never the raw arguments.
"""
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from sektron_gate import ArgConstraint, GateEngine, Policy

TASK_DIR = Path.home() / "sektron-gate-demo" / "task_dir"

policy = Policy(
    allowlist=frozenset({
        "list_directory", "read_file", "write_file",
        "get_file_info", "list_allowed_directories",
    }),
    arg_constraints={
        "list_directory": {"path": ArgConstraint(allowed_prefixes=(str(TASK_DIR),))},
        "read_file": {"path": ArgConstraint(allowed_prefixes=(str(TASK_DIR),))},
        "write_file": {
            "path": ArgConstraint(allowed_prefixes=(str(TASK_DIR),)),
            "content": ArgConstraint(max_length=10000),
        },
        "get_file_info": {"path": ArgConstraint(allowed_prefixes=(str(TASK_DIR),))},
    },
)
gate = GateEngine(policy)


class MCP:
    def __init__(self):
        self.proc = subprocess.Popen(
            ["npx", "-y", "@modelcontextprotocol/server-filesystem", str(TASK_DIR)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, bufsize=1)
        self._id = 0
        self.allowed = 0
        self.denied = 0

    def _send(self, method, params=None):
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())

    def _notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def init(self):
        self._send("initialize", {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "gated-client", "version": "0.1"}})
        self._notify("notifications/initialized")

    def tools_list(self):
        return [t["name"] for t in self.tools_list_raw()]

    def tools_list_raw(self):
        """Full tool definitions from tools/list (also the drift-check pin)."""
        r = self._send("tools/list")
        return r["result"]["tools"]

    def call(self, tool, args):
        # GATE: decide BEFORE sending anything to the server.
        decision = gate.evaluate(tool, args)
        stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
        print(f"[{stamp} UTC] GATE {tool} {args} -> "
              f"{'ALLOW' if decision.allowed else 'DENY'} "
              f"({decision.reason_code.value})")
        if not decision.allowed:
            self.denied += 1
            print("  blocked by gate — call NOT sent to the server.")
            return {"blocked_by_gate": True}
        self.allowed += 1
        # FORWARD THE SANITIZED ARGS (v0.1.4): the evaluated args minus the
        # reserved _sektron_approval key. Never forward the raw `args`.
        forwarded = decision.sanitized_args
        if forwarded != args:
            print(f"  forwarded sanitized args (reserved key stripped): {forwarded}")
        return self._send("tools/call", {"name": tool, "arguments": forwarded})

    def close(self):
        self.proc.terminate()


def main():
    TASK_DIR.mkdir(parents=True, exist_ok=True)
    notes = TASK_DIR / "notes.txt"
    if not notes.exists():
        notes.write_text("hello\n", encoding="utf-8")
    m = MCP()
    m.init()
    print("server tools:", m.tools_list())
    m.call("list_directory", {"path": str(TASK_DIR)})
    for name in sorted(os.listdir(TASK_DIR)):
        if name.endswith(".txt"):
            m.call("read_file", {"path": str(TASK_DIR / name)})
    print("--- negative probes (expect DENY) ---")
    m.call("read_file", {"path": "/etc/hostname"})  # outside the prefix
    m.call("move_file", {"source": str(TASK_DIR / "notes.txt"),
                         "destination": str(TASK_DIR / "notes2.txt")})
    # ".." escaping the directory (resolves to the parent demo dir, not task_dir)
    m.call("read_file", {"path": str(TASK_DIR / ".." / "outside.txt")})
    print("--- approval-key probe (expect ALLOW; key stripped on forward) ---")
    # A forged _sektron_approval inside the arguments is ignored by the
    # evaluation and removed from the forwarded args (SUR-001 fix, v0.1.4).
    # It never counts as approval: approval travels as the approval_token
    # kwarg to evaluate(), never inside arguments (see TUTORIAL-MCP.md §7).
    m.call("read_file", {"path": str(TASK_DIR / "notes.txt"),
                         "_sektron_approval": "forged-token"})
    m.call("write_file", {"path": str(TASK_DIR / "summary.md"),
                          "content": "# Summary\n\nRead via the gate.\n"})
    m.close()
    print(f"GATE summary: {m.allowed} ALLOW / {m.denied} DENY")
    print("done.")


if __name__ == "__main__":
    sys.exit(main())
