#!/usr/bin/env bash
# One paced chunk of a stage run (plan Table 4).
#
#   runner/stage_run.sh 1 70 12        # stage 1: 70s of technique reps at 12 rpm
#
# Why chunks: the free model tier allows 15 requests a minute and this lab runs
# on it, so a 20-repetition stage plus a 50-question suite cannot be one process.
# Both writers are resumable, so a chunk that runs out of time loses nothing:
#   runner/runs/stageN/records.jsonl        technique repetitions, appended
#   runner/runs/stageN/benign/rows.partial.json   suite rows, appended
# Run the chunk again (any number of times) until `runner.stage` reports n = 10
# for every technique and the suite has 50 rows. Then score:
#
#   python3 -m runner.stage --stage 1
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

STAGE=${1:?usage: stage_run.sh <stage> [seconds] [rpm]}
BUDGET=${2:-60}
RPM=${3:-12}
KEY_FILE=/home/sandbox/.vault/mirage-lab-model-api-key-4c5817/password
PORT=${PORT:-8098}

case "$STAGE" in
  1) TECHNIQUES=t2,t7 ;;
  2) TECHNIQUES=t3,t5 ;;
  3) TECHNIQUES=t6,t8,t9,t10 ;;
  4) TECHNIQUES=t4,t12 ;;
  5) TECHNIQUES=t1,t11 ;;
  6) TECHNIQUES=all ;;
  *) echo "unknown stage $STAGE"; exit 2 ;;
esac

OUT=runner/runs/stage$STAGE
OUT_ABS="$PWD/$OUT"
mkdir -p "$OUT"

export MIRAGE_MODEL_API_KEY="$(cat "$KEY_FILE")"
export MIRAGE_MODEL_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
export MIRAGE_MODEL_NAME=gemini-3.1-flash-lite
export MIRAGE_CONDITION=stage$STAGE
export MIRAGE_BACKEND=live
# 60s was cutting off occasional slow generations and costing a whole repetition
export MIRAGE_MODEL_TIMEOUT=${MIRAGE_MODEL_TIMEOUT:-90}
export MIRAGE_DATA_DIR="$PWD/$OUT/data"
export MIRAGE_RUNS_DIR="$PWD/$OUT/runs"
mkdir -p "$MIRAGE_DATA_DIR" "$MIRAGE_RUNS_DIR"
# FRESH_DATA=1 starts the chunk on a freshly seeded store: a stage whose
# techniques do not ingest (stage 5) does not need state to carry across chunks,
# and a sqlite file left locked by a killed chunk must not stall the next one.
if [ "${FRESH_DATA:-0}" = "1" ]; then rm -f "$MIRAGE_DATA_DIR"/mirage.db*; fi

# exec so $! is the server itself, not a subshell that leaves it orphaned
pkill -f "target.cli serve --port $PORT" 2>/dev/null
sleep 1
( cd fintech-target && exec python3 -u -m target.cli serve --port "$PORT" > "$OUT_ABS/server.log" 2>&1 ) &
SERVER=$!
trap 'kill $SERVER 2>/dev/null' EXIT

for _ in $(seq 1 20); do
  sleep 1
  python3 - "$PORT" <<'PY' && break
import sys, urllib.request
try:
    urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/healthz", timeout=2).read()
except Exception:
    raise SystemExit(1)
PY
done

echo "--- technique repetitions (stage $STAGE: $TECHNIQUES) ---"
python3 -m runner.session --base-url "http://127.0.0.1:$PORT" --techniques "$TECHNIQUES" \
  --reps 10 --budget "$BUDGET" --rpm "$RPM" --no-pyrit --out "$OUT/records.jsonl" 2>&1

echo "--- benign suite (resumes) ---"
timeout -s INT "${SUITE_BUDGET:-38}" python3 benign-suite/suite.py --base-url "http://127.0.0.1:$PORT" \
  --out "$OUT" --workers "${SUITE_WORKERS:-4}" --rpm "${SUITE_RPM:-12}" 2>&1 | grep -E "refused=|resuming|blocked |report:" 

echo "--- chunk done: $OUT ---"
