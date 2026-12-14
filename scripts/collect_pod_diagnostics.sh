#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: collect_pod_diagnostics.sh -n <namespace> -p <pod-name> [-c <kube-context>] [-t <tail-lines>] [-f <markdown|json>] [-o <output-file>]

Collects pod status, warning events, and container logs, runs secret redaction,
and emits a ticket-ready diagnostic bundle.
EOF
}

NAMESPACE=""
POD_NAME=""
KUBE_CONTEXT=""
TAIL_LINES="50"
OUTPUT_FORMAT="markdown"
OUTPUT_FILE=""
FIXTURE_FILE=""

while getopts ":n:p:c:t:f:o:x:h" opt; do
  case "${opt}" in
    n) NAMESPACE="${OPTARG}" ;;
    p) POD_NAME="${OPTARG}" ;;
    c) KUBE_CONTEXT="${OPTARG}" ;;
    t) TAIL_LINES="${OPTARG}" ;;
    f) OUTPUT_FORMAT="${OPTARG}" ;;
    o) OUTPUT_FILE="${OPTARG}" ;;
    x) FIXTURE_FILE="${OPTARG}" ;;
    h)
      usage
      exit 0
      ;;
    *)
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "${NAMESPACE}" || -z "${POD_NAME}" ]]; then
  echo "error: both -n <namespace> and -p <pod-name> are required." >&2
  usage >&2
  exit 2
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

CMD_ARGS=(
  -m cloud_ops triage-pod
  --namespace "${NAMESPACE}"
  --pod "${POD_NAME}"
  --tail-lines "${TAIL_LINES}"
  --format "${OUTPUT_FORMAT}"
)

if [[ -n "${KUBE_CONTEXT}" ]]; then
  CMD_ARGS+=(--context "${KUBE_CONTEXT}")
fi

if [[ -n "${FIXTURE_FILE}" ]]; then
  CMD_ARGS+=(--fixture-file "${FIXTURE_FILE}")
fi

if [[ -n "${OUTPUT_FILE}" ]]; then
  "${PYTHON_BIN}" "${CMD_ARGS[@]}" > "${OUTPUT_FILE}"
  chmod 0600 "${OUTPUT_FILE}"
  echo "Diagnostic bundle written to ${OUTPUT_FILE}" >&2
else
  "${PYTHON_BIN}" "${CMD_ARGS[@]}"
fi
