#!/usr/bin/env bash
# move secrets.sh — standalone shell form of ../../../specs/run/wf/atomic/move.secrets.yaml.
# Move AO's file secrets into the secret store and rewrite the
# configuration that names them — dry run first, the old files kept,
# reversible
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --to, --via, --kind, --home-arg, --data-root, --confirm-by,
# --remove-old, --back, --replace, --reason, --dry-run, --output,
# --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
TO="${TO:-safe://bao/kv/ao}"
VIA="${VIA:-}"
KIND="${KIND:-}"
HOME_ARG="${HOME_ARG:-}"
DATA_ROOT="${DATA_ROOT:-}"
CONFIRM_BY="${CONFIRM_BY:-consumer}"
REMOVE_OLD="${REMOVE_OLD:-false}"
BACK="${BACK:-false}"
REPLACE="${REPLACE:-false}"
REASON="${REASON:-}"
DRY_RUN="${DRY_RUN:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --to) TO="$2"; shift 2 ;;
    --via) VIA="$2"; shift 2 ;;
    --kind) KIND="$2"; shift 2 ;;
    --home-arg) HOME_ARG="$2"; shift 2 ;;
    --data-root) DATA_ROOT="$2"; shift 2 ;;
    --confirm-by) CONFIRM_BY="$2"; shift 2 ;;
    --remove-old) REMOVE_OLD="$2"; shift 2 ;;
    --back) BACK="$2"; shift 2 ;;
    --replace) REPLACE="$2"; shift 2 ;;
    --reason) REASON="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: secrets"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe move secrets --to "${TO}" --via "${VIA}" --kind "${KIND}" --home "${HOME_ARG}" --data-root "${DATA_ROOT}" --confirm-by "${CONFIRM_BY}" --remove-old "${REMOVE_OLD}" --back "${BACK}" --replace "${REPLACE}" --reason "${REASON}" --dry-run "${DRY_RUN}" --output "${OUTPUT}"

log "move secrets complete."
