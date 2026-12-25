#!/usr/bin/env bash
# send events.sh — standalone shell form of ../../../specs/run/wf/atomic/send.events.yaml.
# Send the audit to a SIEM: the lines not forwarded yet, each with its
# place in the hash chain
# 1 step(s).
# Required (export as environment variables): TARGET
# Optional (--flag, or environment variable): --workflow, --workload,
# --name, --from-start, --batch, --token-file, --ca-file, --timeout-
# seconds, --dry-run, --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${TARGET:?required — set the TARGET environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
NAME="${NAME:-}"
FROM_START="${FROM_START:-false}"
BATCH="${BATCH:-200}"
TOKEN_FILE="${TOKEN_FILE:-}"
CA_FILE="${CA_FILE:-}"
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-10}"
DRY_RUN="${DRY_RUN:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --from-start) FROM_START="$2"; shift 2 ;;
    --batch) BATCH="$2"; shift 2 ;;
    --token-file) TOKEN_FILE="$2"; shift 2 ;;
    --ca-file) CA_FILE="$2"; shift 2 ;;
    --timeout-seconds) TIMEOUT_SECONDS="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: events"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe send events --target "${TARGET}" --name "${NAME}" --from-start "${FROM_START}" --batch "${BATCH}" --token-file "${TOKEN_FILE}" --ca-file "${CA_FILE}" --timeout-seconds "${TIMEOUT_SECONDS}" --dry-run "${DRY_RUN}" --output "${OUTPUT}"

log "send events complete."
