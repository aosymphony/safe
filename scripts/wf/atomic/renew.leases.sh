#!/usr/bin/env bash
# renew leases.sh — standalone shell form of ../../../specs/run/wf/atomic/renew.leases.yaml.
# One pass of the lease tracker: renew, revoke what was left, report
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --before-seconds, --revoke-ended, --dry-run, --output, --time-limit,
# --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
BEFORE_SECONDS="${BEFORE_SECONDS:-0}"
REVOKE_ENDED="${REVOKE_ENDED:-true}"
DRY_RUN="${DRY_RUN:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --before-seconds) BEFORE_SECONDS="$2"; shift 2 ;;
    --revoke-ended) REVOKE_ENDED="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: leases"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe renew leases --before-seconds "${BEFORE_SECONDS}" --revoke-ended "${REVOKE_ENDED}" --dry-run "${DRY_RUN}" --output "${OUTPUT}"

log "renew leases complete."
