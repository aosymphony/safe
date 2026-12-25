#!/usr/bin/env bash
# render manifest.sh — standalone shell form of ../../../specs/run/wf/atomic/render.manifest.yaml.
# Render the manifest: what AO needs inside each backend
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --backend, --format, --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
BACKEND="${BACKEND:-}"
FORMAT="${FORMAT:-manifest}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --backend) BACKEND="$2"; shift 2 ;;
    --format) FORMAT="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: manifest"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex safe render manifest --backend "${BACKEND}" --format "${FORMAT}" --output "${OUTPUT}"

log "render manifest complete."
