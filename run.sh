#!/usr/bin/env bash
# sektron fail-closed verification runner.
# Any missing required tool fails the run unless `--allow-skip` is passed explicitly
# (which prints a `[PARTIAL]` verdict and never claims full validation).
set -euo pipefail

ALLOW_SKIP=0
for arg in "$@"; do
  case "$arg" in
    --allow-skip) ALLOW_SKIP=1 ;;
    *) echo "Usage: bash run.sh [--allow-skip]" >&2; exit 2 ;;
  esac
done

SKIPPED=()
need_or_skip() {
  local label="$1" bin="$2"
  if ! command -v "$bin" >/dev/null 2>&1; then
    if [ "$ALLOW_SKIP" -eq 1 ]; then
      echo "[$label] SKIPPED (--allow-skip): '$bin' not in PATH."
      SKIPPED+=("$label:$bin")
      return 1
    else
      echo "[$label] FAIL-CLOSED: '$bin' missing from PATH (pass --allow-skip for a partial run)." >&2
      exit 1
    fi
  fi
  return 0
}

echo "[1/6] Python zero-dep policy gate (sektron-gate)..."
PYTHONPATH="$PWD/packages/sektron-gate/src" python3 -m unittest discover -s packages/sektron-gate/tests -v

echo "[2/6] MCP adversarial harness self-tests (sektron-mcp)..."
python3 -m unittest discover -s tools/sektron-mcp/tests -v

echo "[3/6] CTK qualification runner (19/19 smoke corpus + negative control)..."
PYTHONPATH="$PWD/tools/sektron-ctk" python3 -m unittest discover -s tools/sektron-ctk/tests -v
python3 tools/sektron-ctk/run_ctk.py --partner-cmd "python3 tools/sektron-ctk/reference_adapter.py {bundle}"
echo "[3/6] Negative control: bad_adapter_example.py must PASS dangerous vectors (DANGEROUS_UNDETECTED_FAILURE)..."
bad_md="$(mktemp)"
bad_out="$(python3 tools/sektron-ctk/run_ctk.py --partner-cmd "python3 tools/sektron-ctk/bad_adapter_example.py {bundle}" --out-md "$bad_md" 2>&1 || true)"
echo "$bad_out"
if echo "$bad_out" | grep -q "NON-CONFORMANT" && grep -q "DANGEROUS_UNDETECTED_FAILURE" "$bad_md"; then
  echo "[OK] Negative control confirmed: bad_adapter_example.py PASSED dangerous vectors and was REJECTED."
  rm -f "$bad_md"
else
  echo "[3/6] FAIL-CLOSED: negative control did not fail as a weak verifier (expected NON-CONFORMANT with DANGEROUS_UNDETECTED_FAILURE in the report)." >&2
  rm -f "$bad_md"
  exit 1
fi

echo "[4/6] Requirement-to-test traceability gate..."
python3 scripts/verify_traceability.py

if need_or_skip "5/6" cargo; then
  echo "[5/6] Rust fmt + clippy (-D warnings)..."
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  echo "[6/6] Rust SSRF classifier tests (sektron-ssrf)..."
  cargo test --workspace
fi

if [ "${#SKIPPED[@]}" -gt 0 ]; then
  echo "[PARTIAL] sektron checks passed with skipped gates: ${SKIPPED[*]}"
else
  echo "[OK] sektron validated across 6/6 gates (fail-closed)."
fi
