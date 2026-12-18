#!/usr/bin/env bash
# rotate secret.sh — standalone shell form of ../../../specs/run/wf/atomic/rotate.secret.yaml.
# Rotate a secret AO owns that moved into the store: a new key, the
# old one verifying for a grace time
# 1 step(s).
# Required (export as environment variables): REFERENCE
# Optional (--flag, or environment variable): --workflow, --workload,
# --via, --grace-seconds, --home-arg, --data-root, --confirm-by,
# --reason, --ticket, --dry-run, --output, --time-limit, --memory-
# limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${REFERENCE:?required — set the REFERENCE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
VIA="${VIA:-}"
GRACE_SECONDS="${GRACE_SECONDS:-86400}"
HOME_ARG="${HOME_ARG:-}"
DATA_ROOT="${DATA_ROOT:-}"
CONFIRM_BY="${CONFIRM_BY:-consumer}"
REASON="${REASON:-}"
TICKET="${TICKET:-}"
DRY_RUN="${DRY_RUN:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --via) VIA="$2"; shift 2 ;;
    --grace-seconds) GRACE_SECONDS="$2"; shift 2 ;;
    --home-arg) HOME_ARG="$2"; shift 2 ;;
    --data-root) DATA_ROOT="$2"; shift 2 ;;
    --confirm-by) CONFIRM_BY="$2"; shift 2 ;;
    --reason) REASON="$2"; shift 2 ;;
    --ticket) TICKET="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: secret"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe rotate secret --secret "${REFERENCE}" --via "${VIA}" --grace-seconds "${GRACE_SECONDS}" --home "${HOME_ARG}" --data-root "${DATA_ROOT}" --confirm-by "${CONFIRM_BY}" --reason "${REASON}" --ticket "${TICKET}" --dry-run "${DRY_RUN}" --output "${OUTPUT}"

log "rotate secret complete."
