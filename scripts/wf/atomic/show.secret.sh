#!/usr/bin/env bash
# show secret.sh — standalone shell form of ../../../specs/run/wf/atomic/show.secret.yaml.
# Show the versions of one secret — never a value
# 1 step(s).
# Required (export as environment variables): REFERENCE
# Optional (--flag, or environment variable): --workflow, --workload,
# --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${REFERENCE:?required — set the REFERENCE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: secret"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe show secret --secret "${REFERENCE}" --output "${OUTPUT}"

log "show secret complete."
