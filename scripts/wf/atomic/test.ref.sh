#!/usr/bin/env bash
# test ref.sh — standalone shell form of ../../../specs/run/wf/atomic/test.ref.yaml.
# Test a reference: parse it, find its backend, check the policy and
# read the value once without showing it
# 1 step(s).
# Required (export as environment variables): REFERENCE
# Optional (--flag, or environment variable): --workflow, --workload,
# --reason, --job-id, --job-kind, --hold-pid, --output, --time-limit,
# --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${REFERENCE:?required — set the REFERENCE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
REASON="${REASON:-}"
JOB_ID="${JOB_ID:-}"
JOB_KIND="${JOB_KIND:-}"
HOLD_PID="${HOLD_PID:-0}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --reason) REASON="$2"; shift 2 ;;
    --job-id) JOB_ID="$2"; shift 2 ;;
    --job-kind) JOB_KIND="$2"; shift 2 ;;
    --hold-pid) HOLD_PID="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: ref"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe test ref --reference "${REFERENCE}" --reason "${REASON}" --job-id "${JOB_ID}" --job-kind "${JOB_KIND}" --hold-pid "${HOLD_PID}" --output "${OUTPUT}"

log "test ref complete."
