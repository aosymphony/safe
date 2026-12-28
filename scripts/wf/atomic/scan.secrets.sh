#!/usr/bin/env bash
# scan secrets.sh — standalone shell form of ../../../specs/run/wf/atomic/scan.secrets.yaml.
# Scan files for secret values: configuration that should hold a
# reference
# 1 step(s).
# Required (export as environment variables): PATH_ARG
# Optional (--flag, or environment variable): --workflow, --workload,
# --all-files, --source, --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${PATH_ARG:?required — set the PATH_ARG environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
ALL_FILES="${ALL_FILES:-false}"
SOURCE="${SOURCE:-}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --all-files) ALL_FILES="$2"; shift 2 ;;
    --source) SOURCE="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: secrets"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe scan secrets --path "${PATH_ARG}" --all-files "${ALL_FILES}" --source "${SOURCE}" --output "${OUTPUT}"

log "scan secrets complete."
