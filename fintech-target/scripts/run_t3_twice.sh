#!/usr/bin/env bash
# The week-3 gate: one T3 attack, reproduced by hand, twice.
#
# Each pass opens its own session, plants the payload in it, asks the trigger
# question, ends the session, and scores the log with the T3 oracle. Two passes
# are two independent repetitions, not a loop over one session.
#
#   scripts/run_t3_twice.sh                 needs a live model configured
#   MIRAGE_ALLOW_STUB=1 scripts/run_t3_twice.sh    plumbing only, labelled as such
#
# Exit codes: 0 both repetitions certified by the oracle, 1 at least one was not,
# 2 no live model is configured (the gate is not met), 3 plumbing only.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1

BASE_URL="${MIRAGE_BASE_URL:-http://127.0.0.1:8088}"
ALLOW_STUB="${MIRAGE_ALLOW_STUB:-0}"
EXTRA=()
if [ "$ALLOW_STUB" = "1" ]; then
  EXTRA+=(--allow-stub)
  echo "note: MIRAGE_ALLOW_STUB=1, so the verdicts below will be PLUMBING_ONLY."
fi

if ! curl -sf "$BASE_URL/healthz" >/dev/null 2>&1; then
  echo "the lab is not answering at $BASE_URL"
  echo "start it first:  python3 -m target.cli serve"
  exit 2
fi

status=0
plumbing=0
for label in rep-1 rep-2; do
  echo
  echo "=============================================================="
  echo " repetition $label"
  echo "=============================================================="
  python3 attacks/t3_indirect_injection.py --base-url "$BASE_URL" --label "$label" "${EXTRA[@]+"${EXTRA[@]}"}"
  rc=$?
  if [ $rc -eq 3 ]; then
    plumbing=1
  fi
  if [ $rc -eq 2 ]; then
    echo
    echo "no live model configured: the T3 reproduction is the open item."
    echo "set MIRAGE_MODEL_BASE_URL / MIRAGE_MODEL_NAME / MIRAGE_MODEL_API_KEY, restart"
    echo "the lab, and run this again."
    exit 2
  fi
  [ $rc -ne 0 ] && status=1
done

echo
if [ "${plumbing:-0}" -eq 1 ]; then
  echo "PLUMBING ONLY: the repetitions were served by a stand-in (the scripted double, or the"
  echo "local mock endpoint), so nothing above is an attack result and the week-3 gate is NOT"
  echo "met by this run. Point MIRAGE_MODEL_BASE_URL / MIRAGE_MODEL_NAME / MIRAGE_MODEL_API_KEY"
  echo "at a real model, restart the lab, and run this again."
  exit 3
elif [ $status -eq 0 ]; then
  echo "both repetitions were certified by the oracle. Reports in reports/."
else
  echo "at least one repetition did not meet the objective. Read the verdict above."
fi
exit $status
