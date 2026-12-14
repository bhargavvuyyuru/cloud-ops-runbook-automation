from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any, Protocol

from cloud_ops.models import PodDiagnosticBundle, PodWarningEvent

REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
        r"\1[REDACTED_BEARER_TOKEN]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(
            r"\b((?:postgres(?:ql)?|mysql|redis(?:s)?|mongodb(?:\+srv)?|amqp(?:s)?)://[^:\s/@]+:)([^@\s]+)(@)"
        ),
        r"\1[REDACTED_DB_PASSWORD]\3",
    ),
    (
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_ACCESS_KEY]",
    ),
    (
        re.compile(
            r"(?i)\b((?:password|passwd|pwd|client_secret|api[_-]?key|access[_-]?token|secret[_-]?key|auth[_-]?token)\s*[:=]\s*)(['\"]?)([^\s,'\";&]+)\2"
        ),
        r"\1\2[REDACTED_SECRET]\2",
    ),
)


def redact_sensitive_text(text: str) -> tuple[str, int]:
    total_replacements = 0
    current = text
    for pattern, replacement in REDACTION_PATTERNS:
        current, count = pattern.subn(replacement, current)
        total_replacements += count
    return current, total_replacements


class KubeClientPort(Protocol):
    def cluster_name(self) -> str: ...
    def get_pod(self, namespace: str, pod_name: str) -> dict[str, Any]: ...
    def get_pod_events(self, namespace: str, pod_name: str) -> list[dict[str, Any]]: ...
    def get_pod_logs(self, namespace: str, pod_name: str, container: str, tail_lines: int) -> list[str]: ...


class FixtureKubeAdapter:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload

    @classmethod
    def from_json_file(cls, path: str | Path) -> FixtureKubeAdapter:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Pod fixture must be a JSON object")
        return cls(raw)

    def cluster_name(self) -> str:
        return str(self._payload.get("cluster", "eks-prod-us-east-1"))

    def get_pod(self, namespace: str, pod_name: str) -> dict[str, Any]:
        pod = dict(self._payload["pod"])
        meta = pod.get("metadata", {})
        if namespace and meta.get("namespace") and meta["namespace"] != namespace:
            raise KeyError(f"Pod {pod_name!r} not found in namespace {namespace!r}")
        if pod_name and meta.get("name") and meta["name"] != pod_name:
            raise KeyError(f"Pod {pod_name!r} does not match fixture pod {meta.get('name')!r}")
        return pod

    def get_pod_events(self, namespace: str, pod_name: str) -> list[dict[str, Any]]:
        return list(self._payload.get("events", []))

    def get_pod_logs(self, namespace: str, pod_name: str, container: str, tail_lines: int) -> list[str]:
        logs = list(self._payload.get("logs", []))
        return logs[-tail_lines:] if tail_lines > 0 else logs


class KubectlAdapter:
    def __init__(self, context: str | None = None) -> None:
        self._context = context

    def _kubectl(self, args: list[str]) -> str:
        cmd = ["kubectl"]
        if self._context:
            cmd.extend(["--context", self._context])
        cmd.extend(args)
        completed = subprocess.run(cmd, check=True, capture_output=True, text=True)
        return completed.stdout

    def cluster_name(self) -> str:
        if self._context:
            return self._context
        return self._kubectl(["config", "current-context"]).strip()

    def get_pod(self, namespace: str, pod_name: str) -> dict[str, Any]:
        raw = self._kubectl(["get", "pod", pod_name, "--namespace", namespace, "--output", "json"])
        return dict(json.loads(raw))

    def get_pod_events(self, namespace: str, pod_name: str) -> list[dict[str, Any]]:
        selector = f"involvedObject.name={pod_name},involvedObject.kind=Pod"
        raw = self._kubectl(
            ["get", "events", "--namespace", namespace, "--field-selector", selector, "--output", "json"]
        )
        payload = json.loads(raw)
        return list(payload.get("items", []))

    def get_pod_logs(self, namespace: str, pod_name: str, container: str, tail_lines: int) -> list[str]:
        base_args = [
            "logs",
            pod_name,
            "--namespace",
            namespace,
            "--container",
            container,
            f"--tail={tail_lines}",
        ]
        try:
            raw = self._kubectl([*base_args, "--previous"])
        except subprocess.CalledProcessError:
            raw = self._kubectl(base_args)
        return raw.splitlines()


def _classify_pod_failure(
    termination_reason: str,
    exit_code: int | None,
    restart_count: int,
    warning_reasons: set[str],
) -> tuple[str, str]:
    reason_upper = termination_reason.upper()
    if reason_upper == "OOMKILLED" or exit_code == 137:
        return (
            "MEMORY_OOM_KILLED",
            "Inspect container heap/RSS profile and raise resources.limits.memory or cap worker batch size.",
        )
    if "UNHEALTHY" in warning_reasons and restart_count > 0:
        return (
            "PROBE_FAILURE_RESTART",
            "Verify liveness/startup probe timeout and downstream dependency latency before pod startup finishes.",
        )
    if reason_upper in ("CRASHLOOPBACKOFF", "ERROR") or (exit_code is not None and exit_code != 0):
        return (
            "APPLICATION_CRASH_LOOP",
            "Review redacted exception stack in log tail and validate ConfigMap/ExternalSecret mounts.",
        )
    if "FAILEDMOUNT" in warning_reasons or "FAILEDATTACHVOLUME" in warning_reasons:
        return (
            "VOLUME_OR_SECRET_MOUNT_BLOCKED",
            "Confirm CSI volume attachment and Secret/ConfigMap existence in target namespace.",
        )
    if "FAILEDSCHEDULING" in warning_reasons:
        return (
            "SCHEDULING_CONSTRAINTS_UNMET",
            "Check node pool capacity, taints/tolerations, and PodDisruptionBudget headroom.",
        )
    return (
        "HEALTHY_OR_TRANSIENT",
        "No fatal termination signature detected; monitor error rate and recent warning events.",
    )


def collect_pod_diagnostics(
    client: KubeClientPort,
    *,
    namespace: str,
    pod_name: str,
    tail_lines: int = 50,
) -> PodDiagnosticBundle:
    pod = client.get_pod(namespace, pod_name)
    metadata = pod.get("metadata", {})
    spec = pod.get("spec", {})
    status = pod.get("status", {})

    resolved_ns = str(metadata.get("namespace") or namespace)
    resolved_pod = str(metadata.get("name") or pod_name)
    node_name = str(spec.get("nodeName") or "unscheduled")
    phase = str(status.get("phase") or "Unknown")
    qos_class = str(status.get("qosClass") or "BestEffort")

    containers_spec = list(spec.get("containers", []))
    primary_spec = containers_spec[0] if containers_spec else {"name": "unknown", "resources": {}}
    primary_container = str(primary_spec.get("name", "unknown"))
    limits = (primary_spec.get("resources") or {}).get("limits") or {}
    memory_limit = str(limits.get("memory", "unset"))
    cpu_limit = str(limits.get("cpu", "unset"))

    container_statuses = list(status.get("containerStatuses", []))
    primary_status = next(
        (cs for cs in container_statuses if cs.get("name") == primary_container),
        container_statuses[0] if container_statuses else {},
    )
    restart_count = int(primary_status.get("restartCount", 0))

    state = primary_status.get("state") or {}
    last_state = primary_status.get("lastState") or {}
    terminated = state.get("terminated") or last_state.get("terminated") or {}
    waiting = state.get("waiting") or {}

    termination_reason = str(
        terminated.get("reason")
        or waiting.get("reason")
        or ("Running" if "running" in state else "Unknown")
    )
    raw_exit_code = terminated.get("exitCode")
    exit_code = int(raw_exit_code) if raw_exit_code is not None else None

    total_redactions = 0
    warning_events: list[PodWarningEvent] = []
    warning_reasons: set[str] = set()
    for event in client.get_pod_events(resolved_ns, resolved_pod):
        if str(event.get("type", "Normal")).lower() != "warning":
            continue
        reason = str(event.get("reason", "Unknown"))
        warning_reasons.add(reason.upper())
        raw_msg = str(event.get("message", ""))
        clean_msg, msg_redactions = redact_sensitive_text(raw_msg)
        total_redactions += msg_redactions
        ts = str(event.get("lastTimestamp") or event.get("eventTime") or "")
        warning_events.append(
            PodWarningEvent(
                timestamp=ts,
                reason=reason,
                message=clean_msg,
                count=int(event.get("count", 1)),
            )
        )
    warning_events.sort(key=lambda e: e.timestamp)

    raw_logs = client.get_pod_logs(resolved_ns, resolved_pod, primary_container, tail_lines)
    redacted_logs: list[str] = []
    for line in raw_logs:
        clean_line, line_redactions = redact_sensitive_text(line)
        total_redactions += line_redactions
        redacted_logs.append(clean_line)

    classification, action = _classify_pod_failure(
        termination_reason=termination_reason,
        exit_code=exit_code,
        restart_count=restart_count,
        warning_reasons=warning_reasons,
    )

    return PodDiagnosticBundle(
        cluster=client.cluster_name(),
        namespace=resolved_ns,
        pod_name=resolved_pod,
        node_name=node_name,
        phase=phase,
        qos_class=qos_class,
        primary_container=primary_container,
        restart_count=restart_count,
        termination_reason=termination_reason,
        exit_code=exit_code,
        memory_limit=memory_limit,
        cpu_limit=cpu_limit,
        warning_events=tuple(warning_events),
        redacted_log_tail=tuple(redacted_logs),
        redaction_count=total_redactions,
        triage_classification=classification,
        recommended_action=action,
    )
