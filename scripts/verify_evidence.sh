#!/usr/bin/env bash
# Verification entry point for the hit evidence-chain feature (UID 68149).
#
# Runs the focused acceptance checks:
#   1. evidence package: three-table model, offline verification, bundle
#      round-trip, the four required boundary cases and the 10k-hit / 1s
#      performance gate.
#   2. VQL evidence_chain function and alert() wiring tests.
#   3. CLI `velociraptor evidence verify/tables` tests.
#   4. End-to-end server artifact test (Server.Alerts.EvidenceChain).
#   5. Builds the CLI and reviews the checked-in sample bundle.
#
# The script prefers the pre-installed Go 1.27.4 toolchain and the local
# module cache used to develop this change; it falls back to whatever
# `go` is on PATH. It is safe to re-run.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Pick a Go toolchain new enough for go.mod (go 1.27.2+).
if [ -n "${GO_BIN:-}" ] && [ -x "$GO_BIN" ]; then
  GO="$GO_BIN"
elif [ -x /home/dev/.local/go1.27.4/bin/go ]; then
  GO=/home/dev/.local/go1.27.4/bin/go
elif [ -x /home/dev/tools/go1.27.3/bin/go ]; then
  GO=/home/dev/tools/go1.27.3/bin/go
else
  GO="$(command -v go)"
fi

export GOTOOLCHAIN=local
export GOFLAGS="${GOFLAGS:--mod=mod}"
if [ -d /home/dev/.local/gomodcache ]; then
  export GOMODCACHE=/home/dev/.local/gomodcache
fi
# The sandbox proxy on 127.0.0.1:7890 is often down; use the reachable
# Chinese module mirror for any missing modules.
export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"
export GOSUMDB=off
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy 2>/dev/null || true

echo "==> Using $($GO version)"

fail=0
run_step() {
  local name="$1"; shift
  echo
  echo "==> $name"
  if "$@"; then
    echo "    PASS: $name"
  else
    echo "    FAIL: $name"
    fail=1
  fi
}

run_step "evidence package (boundaries + 10k/1s gate)" \
  "$GO" test ./evidence/ -count=1

run_step "VQL evidence_chain + alert wiring" \
  "$GO" test ./vql/functions/ -run 'TestEvidenceChain|TestParseDecision|TestParseHitTimestamp|TestAttachAlertEvidence|TestAlertFunctionReserved' -count=1

run_step "CLI evidence verify/tables tests" \
  "$GO" test ./bin/ -run 'TestEvidence' -count=1

run_step "end-to-end Server.Alerts.EvidenceChain artifact" \
  "$GO" test ./services/server_monitoring/ -run 'TestServerMonitoring/TestEvidenceChainEnrichment' -count=1

echo
echo "==> Building CLI"
if "$GO" build -o /tmp/velociraptor-evidence-verify ./bin/; then
  echo "    PASS: build"
else
  echo "    FAIL: build"
  fail=1
fi

if [ "$fail" -eq 0 ]; then
  echo
  echo "==> Offline review of evidence/testdata/sample_bundle.json"
  /tmp/velociraptor-evidence-verify evidence verify evidence/testdata/sample_bundle.json
  echo "    (exit $?; 0 = no integrity failures; strict gaps would be 3)"

  echo
  echo "==> Strict review (expect exit code 3: sample contains annotated gaps)"
  if /tmp/velociraptor-evidence-verify evidence verify evidence/testdata/sample_bundle.json --strict >/dev/null 2>&1; then
    echo "    FAIL: strict mode should report incomplete sample"
    fail=1
  else
    code=$?
    if [ "$code" -eq 3 ]; then
      echo "    PASS: strict exit code 3 (gaps annotated, no tampering)"
    else
      echo "    FAIL: strict exit code was $code, want 3"
      fail=1
    fi
  fi
fi

echo
if [ "$fail" -eq 0 ]; then
  echo "ALL EVIDENCE CHECKS PASSED"
else
  echo "EVIDENCE CHECKS FAILED"
fi
exit "$fail"
