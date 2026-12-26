#!/usr/bin/env bash
# trace secret.sh — standalone shell form of ../../../specs/run/wf/atomic/trace.secret.yaml.
# Trace a found secret to what it opens: accounts, certificates, the
# secrets of the store, a token's policies — by fingerprint only
# 1 step(s).
# Required (export as environment variables): PATH_ARG
# Optional (--flag, or environment variable): --workflow, --workload,
# --key, --line, --all-files, --backend, --certs, --lookup, --output,
# --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${PATH_ARG:?required — set the PATH_ARG environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
KEY="${KEY:-}"
LINE="${LINE:-0}"
ALL_FILES="${ALL_FILES:-false}"
BACKEND="${BACKEND:-}"
CERTS="${CERTS:-}"
LOOKUP="${LOOKUP:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --key) KEY="$2"; shift 2 ;;
    --line) LINE="$2"; shift 2 ;;
    --all-files) ALL_FILES="$2"; shift 2 ;;
    --backend) BACKEND="$2"; shift 2 ;;
    --certs) CERTS="$2"; shift 2 ;;
    --lookup) LOOKUP="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: secret"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe trace secret --path "${PATH_ARG}" --key "${KEY}" --line "${LINE}" --all-files "${ALL_FILES}" --backend "${BACKEND}" --certs "${CERTS}" --lookup "${LOOKUP}" --output "${OUTPUT}"

log "trace secret complete."
