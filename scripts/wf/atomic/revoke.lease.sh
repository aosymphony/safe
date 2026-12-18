#!/usr/bin/env bash
# revoke lease.sh — standalone shell form of ../../../specs/run/wf/atomic/revoke.lease.yaml.
# Revoke a lease at its backend now: one lease, a job's leases, or
# every lease an ended consumer left
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --lease-name, --job-id, --ended, --reason, --dry-run, --time-limit,
# --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
LEASE_NAME="${LEASE_NAME:-}"
JOB_ID="${JOB_ID:-}"
ENDED="${ENDED:-false}"
REASON="${REASON:-}"
DRY_RUN="${DRY_RUN:-false}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --lease-name) LEASE_NAME="$2"; shift 2 ;;
    --job-id) JOB_ID="$2"; shift 2 ;;
    --ended) ENDED="$2"; shift 2 ;;
    --reason) REASON="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: lease"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe revoke lease --lease "${LEASE_NAME}" --job-id "${JOB_ID}" --ended "${ENDED}" --reason "${REASON}" --dry-run "${DRY_RUN}"

log "revoke lease complete."
