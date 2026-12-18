#!/usr/bin/env bash
# list events.sh — standalone shell form of ../../../specs/run/wf/atomic/list.events.yaml.
# List the audit events: who used which reference, how, when, with
# what result
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --pattern, --since, --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
PATTERN="${PATTERN:-}"
SINCE="${SINCE:-}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --pattern) PATTERN="$2"; shift 2 ;;
    --since) SINCE="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: events"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe list events --pattern "${PATTERN}" --since "${SINCE}" --output "${OUTPUT}"

log "list events complete."
