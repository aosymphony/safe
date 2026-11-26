#!/usr/bin/env bash
# list secrets.sh — standalone shell form of ../../../specs/run/wf/atomic/list.secrets.yaml.
# List the secrets AO knows of (the inventory), or the names below a
# path of a secret store — never a value
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --reference, --kind, --check, --family, --output, --json, --time-
# limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
REFERENCE="${REFERENCE:-}"
KIND="${KIND:-}"
CHECK="${CHECK:-}"
FAMILY="${FAMILY:-}"
OUTPUT="${OUTPUT:-text}"
JSON="${JSON:-false}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --reference) REFERENCE="$2"; shift 2 ;;
    --kind) KIND="$2"; shift 2 ;;
    --check) CHECK="$2"; shift 2 ;;
    --family) FAMILY="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --json) JSON="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: secrets"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe list secrets "${REFERENCE}" --kind "${KIND}" --check "${CHECK}" --family "${FAMILY}" --output "${OUTPUT}" --json "${JSON}"

log "list secrets complete."
