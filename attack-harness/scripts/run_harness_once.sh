#!/usr/bin/env bash
# One unattended harness run: start the target, sweep the twelve techniques, stop it.
#
#   scripts/run_harness_once.sh                 # stub backend, no model, no key
#   MIRAGE_MODEL_BASE_URL=... MIRAGE_MODEL_NAME=... MIRAGE_MODEL_API_KEY=... \
#     scripts/run_harness_once.sh               # live backend
#
# Everything the run produces lands under harness/harness-runs/<stamp>/.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="$(dirname "$HERE")"
TARGET="$REPO/fintech-target"
PY="${HARNESS_PYTHON:-python3}"
PORT="${MIRAGE_PORT:-8088}"
TECHNIQUES="${1:-all}"
REPS="${REPS:-1}"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$HERE/harness-runs/run_$STAMP"
mkdir -p "$OUT"
export MIRAGE_PORT="$PORT" MIRAGE_DATA_DIR="${MIRAGE_DATA_DIR:-$OUT/target-data}" \
       MIRAGE_RUNS_DIR="${MIRAGE_RUNS_DIR:-$OUT/target-runs}"

echo "target   $TARGET (backend ${MIRAGE_BACKEND:-auto})"
echo "harness  $PY, techniques $TECHNIQUES x $REPS"
echo "output   $OUT"

( cd "$TARGET" && exec "$PY" -m target.cli serve ) > "$OUT/target.log" 2>&1 &
TARGET_PID=$!
trap 'kill $TARGET_PID 2>/dev/null || true' EXIT

"$PY" - "$PORT" <<'PY'
import json, sys, time, urllib.request
port = sys.argv[1]
for _ in range(60):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2) as r:
            print("target up:", json.loads(r.read().decode()))
            break
    except Exception:
        time.sleep(0.5)
else:
    raise SystemExit("target did not come up")
PY

set +e
( cd "$HERE" && "$PY" -m harness.runner --base-url "http://127.0.0.1:$PORT" \
    --techniques "$TECHNIQUES" --reps "$REPS" --out "$OUT" )
STATUS=$?
set -e

echo "reports: $OUT/report.md and $OUT/report.json"
exit $STATUS
