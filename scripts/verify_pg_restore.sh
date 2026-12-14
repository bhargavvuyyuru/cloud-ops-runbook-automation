#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: verify_pg_restore.sh -m <manifest.json> [--live-pg] [-f <markdown|json>] [-o <receipt.json>]

Validates backup dump SHA-256 checksum, restores into an isolated target database,
verifies schema fingerprint and row counts against RTO thresholds, and drops the
ephemeral database on exit.
EOF
}

MANIFEST_PATH=""
LIVE_PG="false"
OUTPUT_FORMAT="json"
RECEIPT_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -m|--manifest)
      MANIFEST_PATH="${2:-}"
      shift 2
      ;;
    --live-pg)
      LIVE_PG="true"
      shift
      ;;
    -f|--format)
      OUTPUT_FORMAT="${2:-json}"
      shift 2
      ;;
    -o|--output)
      RECEIPT_FILE="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "${MANIFEST_PATH}" ]]; then
  echo "error: --manifest <manifest.json> is required." >&2
  usage >&2
  exit 2
fi

if [[ ! -f "${MANIFEST_PATH}" ]]; then
  echo "error: manifest file '${MANIFEST_PATH}' does not exist." >&2
  exit 2
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

CMD_ARGS=(
  -m cloud_ops verify-restore
  --manifest "${MANIFEST_PATH}"
  --format "${OUTPUT_FORMAT}"
)

if [[ "${LIVE_PG}" == "true" ]]; then
  CMD_ARGS+=(--live-pg)
fi

if [[ -n "${RECEIPT_FILE}" ]]; then
  "${PYTHON_BIN}" "${CMD_ARGS[@]}" > "${RECEIPT_FILE}"
  echo "Restore verification receipt saved to ${RECEIPT_FILE}" >&2
else
  "${PYTHON_BIN}" "${CMD_ARGS[@]}"
fi
