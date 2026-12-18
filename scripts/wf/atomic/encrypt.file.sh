#!/usr/bin/env bash
# encrypt file.sh — standalone shell form of ../../../specs/run/wf/atomic/encrypt.file.yaml.
# Encrypt a file under a data key of its own
# 1 step(s).
# Required (export as environment variables): FILE, KEY_REFERENCE
# Optional (--flag, or environment variable): --workflow, --workload,
# --output-file, --reason, --dry-run, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${FILE:?required — set the FILE environment variable}"
: "${KEY_REFERENCE:?required — set the KEY_REFERENCE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
OUTPUT_FILE="${OUTPUT_FILE:-}"
REASON="${REASON:-}"
DRY_RUN="${DRY_RUN:-false}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --output-file) OUTPUT_FILE="$2"; shift 2 ;;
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
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe encrypt file --file "${FILE}" --key "${KEY_REFERENCE}" --out "${OUTPUT_FILE}" --reason "${REASON}" --dry-run "${DRY_RUN}"

log "encrypt file complete."
