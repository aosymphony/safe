#!/usr/bin/env bash
# resolve ref.sh — standalone shell form of ../../../specs/run/wf/atomic/resolve.ref.yaml.
# Read one reference for its consumer: the value onto a pipe, never a
# terminal
# 1 step(s).
# Required (export as environment variables): REFERENCE
# Optional (--flag, or environment variable): --workflow, --workload,
# --family, --reason, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${REFERENCE:?required — set the REFERENCE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
FAMILY="${FAMILY:-a family}"
REASON="${REASON:-its own secret}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --family) FAMILY="$2"; shift 2 ;;
    --reason) REASON="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: ref"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe resolve ref "${REFERENCE}" --family "${FAMILY}" --reason "${REASON}"

log "resolve ref complete."
