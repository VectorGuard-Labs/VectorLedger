#!/usr/bin/env bash
# scripts/bench-gate.sh
#
# End-to-end performance gate.
#
# Starts a release-built server against a throw-away data directory, drives a
# short mixed workload with vledger-bench, and fails when:
#   * any transaction errors, or
#   * throughput falls below the configured floor.
#
# The floor is deliberately conservative: it catches catastrophic regressions
# (for example a synchronous fsync on every read) without turning normal CI
# noise into a red build.  Raise it locally with MIN_TPS=<n> when investigating
# performance.
#
# Usage:
#   scripts/bench-gate.sh                 # uses target/release binaries
#   VLEDGER_BIN=... VLEDGER_BENCH_BIN=... scripts/bench-gate.sh
#
# Exit codes:
#   0 — gate passed
#   1 — throughput below floor or transaction errors
#   2 — setup failure (server did not start, credentials missing)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

VLEDGER_BIN="${VLEDGER_BIN:-${REPO_ROOT}/target/release/vledger}"
VLEDGER_BENCH_BIN="${VLEDGER_BENCH_BIN:-${REPO_ROOT}/target/release/vledger-bench}"
MIN_TPS="${MIN_TPS:-20}"
CLIENTS="${BENCH_CLIENTS:-3}"
TRANSACTIONS="${BENCH_TRANSACTIONS:-100}"
WARMUP="${BENCH_WARMUP:-10}"

for bin in "$VLEDGER_BIN" "$VLEDGER_BENCH_BIN"; do
    if [[ ! -x "$bin" ]]; then
        echo "error: missing binary '$bin' (build with: cargo build --release --locked)" >&2
        exit 2
    fi
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/vledger-bench-gate.XXXXXX")"
DATA_DIR="$WORK/data"
REPORT="$WORK/report.json"
SERVER_LOG="$WORK/server.log"
SERVER_PID=""

cleanup() {
    if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
ADDR="127.0.0.1:${PORT}"

echo "── benchmarking $ADDR (${CLIENTS} clients × ${TRANSACTIONS} txns) ──"

"$VLEDGER_BIN" init --data-dir "$DATA_DIR" --key-source file >/dev/null

"$VLEDGER_BIN" start \
    --data-dir "$DATA_DIR" \
    --bind "$ADDR" \
    --wal-sync-mode group_commit \
    --metrics-addr "" \
    >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!

# Wait for the TLS listener to accept connections.
if ! python3 - "$PORT" <<'PY'
import socket, sys, time

port = int(sys.argv[1])
deadline = time.time() + 30
while time.time() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            sys.exit(0)
    except OSError:
        time.sleep(0.1)
sys.exit(1)
PY
then
    echo "error: server did not start listening on $ADDR" >&2
    tail -40 "$SERVER_LOG" >&2
    exit 2
fi

CRED_FILE="$DATA_DIR/catalog/.admin_initial_credentials"
if [[ ! -f "$CRED_FILE" ]]; then
    echo "error: admin credentials were not written to $CRED_FILE" >&2
    tail -40 "$SERVER_LOG" >&2
    exit 2
fi
PASSWORD="$(awk -F': *' '/^Password:/{print $2; exit}' "$CRED_FILE")"
if [[ -z "$PASSWORD" ]]; then
    echo "error: could not parse the admin password" >&2
    exit 2
fi

set +e
"$VLEDGER_BENCH_BIN" \
    --server "$ADDR" \
    --username admin \
    --password "$PASSWORD" \
    --clients "$CLIENTS" \
    --transactions "$TRANSACTIONS" \
    --warmup "$WARMUP" \
    --workload mixed \
    --wal-sync-mode group_commit \
    --report "$REPORT"
BENCH_EXIT=$?
set -e

if [[ ! -f "$REPORT" ]]; then
    echo "error: benchmark produced no report (exit $BENCH_EXIT)" >&2
    tail -40 "$SERVER_LOG" >&2
    exit 2
fi

python3 - "$REPORT" "$MIN_TPS" <<'PY'
import json, sys

path, floor = sys.argv[1], float(sys.argv[2])
with open(path, encoding="utf-8") as handle:
    report = json.load(handle)

results = report["results"]
tps = float(results["tps"])
errors = int(results["errors"])
p99 = float(results["latency_ms"]["p99"])

print(f"  TPS          : {tps:.1} (floor {floor:.1})")
print(f"  p99 latency  : {p99:.2f} ms")
print(f"  errors       : {errors}")

if errors:
    print("FAIL: benchmark reported transaction errors", file=sys.stderr)
    sys.exit(1)
if tps < floor:
    print(f"FAIL: throughput {tps:.1} TPS is below the {floor:.1} TPS floor", file=sys.stderr)
    sys.exit(1)
print("PASS: benchmark gate")
PY
