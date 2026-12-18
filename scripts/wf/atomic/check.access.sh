#!/usr/bin/env bash
# check access.sh — standalone shell form of ../../../specs/run/wf/atomic/check.access.yaml.
# Check an access against AO's policy: allowed by which rule, or
# refused and why
# 1 step(s).
# Required (export as environment variables): REFERENCE
# Optional (--flag, or environment variable): --workflow, --workload,
# --operation, --principal, --assurance, --job-id, --job-kind,
# --ticket, --approver, --channel, --break-glass, --output, --time-
# limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${REFERENCE:?required — set the REFERENCE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
OPERATION="${OPERATION:-get}"
PRINCIPAL="${PRINCIPAL:-}"
ASSURANCE="${ASSURANCE:-aal1}"
JOB_ID="${JOB_ID:-}"
JOB_KIND="${JOB_KIND:-}"
TICKET="${TICKET:-}"
APPROVER="${APPROVER:-}"
CHANNEL="${CHANNEL:-worker}"
BREAK_GLASS="${BREAK_GLASS:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --operation) OPERATION="$2"; shift 2 ;;
    --principal) PRINCIPAL="$2"; shift 2 ;;
    --assurance) ASSURANCE="$2"; shift 2 ;;
    --job-id) JOB_ID="$2"; shift 2 ;;
    --job-kind) JOB_KIND="$2"; shift 2 ;;
    --ticket) TICKET="$2"; shift 2 ;;
    --approver) APPROVER="$2"; shift 2 ;;
    --channel) CHANNEL="$2"; shift 2 ;;
    --break-glass) BREAK_GLASS="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: access"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe check access --reference "${REFERENCE}" --operation "${OPERATION}" --principal "${PRINCIPAL}" --assurance "${ASSURANCE}" --job-id "${JOB_ID}" --job-kind "${JOB_KIND}" --ticket "${TICKET}" --approver "${APPROVER}" --channel "${CHANNEL}" --break-glass "${BREAK_GLASS}" --output "${OUTPUT}"

log "check access complete."
