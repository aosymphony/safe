#!/usr/bin/env bash
# show key.sh — standalone shell form of ../../../specs/run/wf/atomic/show.key.yaml.
# Show a key: its versions and rotations, a signing key's public key —
# never the key
# 1 step(s).
# Required (export as environment variables): KEY
# Optional (--flag, or environment variable): --workflow, --workload,
# --json, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${KEY:?required — set the KEY environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
JSON="${JSON:-false}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --json) JSON="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: key"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe show key "${KEY}" --json "${JSON}"

log "show key complete."
