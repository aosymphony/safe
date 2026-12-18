#!/usr/bin/env bash
# end key.sh — standalone shell form of ../../../specs/run/wf/atomic/end.key.yaml.
# End the old versions of a rotated key once their overlap is over
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --key-reference, --forget-missing, --changes-approval, --reason,
# --ticket, --dry-run, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
KEY_REFERENCE="${KEY_REFERENCE:-}"
FORGET_MISSING="${FORGET_MISSING:-false}"
CHANGES_APPROVAL="${CHANGES_APPROVAL:-}"
REASON="${REASON:-}"
TICKET="${TICKET:-}"
DRY_RUN="${DRY_RUN:-false}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --key-reference) KEY_REFERENCE="$2"; shift 2 ;;
    --forget-missing) FORGET_MISSING="$2"; shift 2 ;;
    --changes-approval) CHANGES_APPROVAL="$2"; shift 2 ;;
    --reason) REASON="$2"; shift 2 ;;
    --ticket) TICKET="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: key"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe end key --key "${KEY_REFERENCE}" --forget-missing "${FORGET_MISSING}" --changes-approval "${CHANGES_APPROVAL}" --reason "${REASON}" --ticket "${TICKET}" --dry-run "${DRY_RUN}"

log "end key complete."
