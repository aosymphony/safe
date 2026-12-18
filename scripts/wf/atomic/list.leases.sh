#!/usr/bin/env bash
# list leases.sh — standalone shell form of ../../../specs/run/wf/atomic/list.leases.yaml.
# List the leases AO holds: dynamic credentials and login tokens, each
# with its consumer and its time left
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --state, --near-seconds, --emit, --output, --time-limit, --memory-
# limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
STATE="${STATE:-open}"
NEAR_SECONDS="${NEAR_SECONDS:-300}"
EMIT="${EMIT:-table}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --state) STATE="$2"; shift 2 ;;
    --near-seconds) NEAR_SECONDS="$2"; shift 2 ;;
    --emit) EMIT="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: leases"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe list leases --state "${STATE}" --near-seconds "${NEAR_SECONDS}" --emit "${EMIT}" --output "${OUTPUT}"

log "list leases complete."
