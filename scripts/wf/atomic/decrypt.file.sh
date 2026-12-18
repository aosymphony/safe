#!/usr/bin/env bash
# decrypt file.sh — standalone shell form of ../../../specs/run/wf/atomic/decrypt.file.yaml.
# Decrypt a file that `encrypt file` made
# 1 step(s).
# Required (export as environment variables): FILE, OUTPUT_FILE
# Optional (--flag, or environment variable): --workflow, --workload,
# --reason, --dry-run, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${FILE:?required — set the FILE environment variable}"
: "${OUTPUT_FILE:?required — set the OUTPUT_FILE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
REASON="${REASON:-}"
DRY_RUN="${DRY_RUN:-false}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --reason) REASON="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: file"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe decrypt file --file "${FILE}" --out "${OUTPUT_FILE}" --reason "${REASON}" --dry-run "${DRY_RUN}"

log "decrypt file complete."
