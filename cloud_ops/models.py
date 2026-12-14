from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class OrphanedVolume:
    volume_id: str
    region: str
    volume_type: str
    size_gb: int
    iops: int
    throughput_mbps: int
    idle_days: int
    monthly_cost_usd: float
    tags: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class StaleSnapshot:
    snapshot_id: str
    region: str
    volume_id: str
    size_gb: int
    age_days: int
    storage_tier: str
    monthly_cost_usd: float
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class UnattachedAddress:
    allocation_id: str
    public_ip: str
    region: str
    idle_days: int
    monthly_cost_usd: float
    tags: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class IamFinding:
    policy_name: str
    policy_arn: str
    statement_sid: str
    severity: str
    wildcard_actions: tuple[str, ...]
    wildcard_resources: tuple[str, ...]
    attached_principals: tuple[str, ...]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["wildcard_actions"] = list(self.wildcard_actions)
        data["wildcard_resources"] = list(self.wildcard_resources)
        data["attached_principals"] = list(self.attached_principals)
        return data


@dataclass(frozen=True)
class WasteAuditReport:
    account_id: str
    evaluated_at: str
    orphaned_volumes: tuple[OrphanedVolume, ...]
    stale_snapshots: tuple[StaleSnapshot, ...]
    unattached_addresses: tuple[UnattachedAddress, ...]
    iam_findings: tuple[IamFinding, ...]
    total_monthly_waste_usd: float
    annualized_waste_usd: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "account_id": self.account_id,
            "evaluated_at": self.evaluated_at,
            "summary": {
                "orphaned_volume_count": len(self.orphaned_volumes),
                "stale_snapshot_count": len(self.stale_snapshots),
                "unattached_address_count": len(self.unattached_addresses),
                "iam_finding_count": len(self.iam_findings),
                "total_monthly_waste_usd": self.total_monthly_waste_usd,
                "annualized_waste_usd": self.annualized_waste_usd,
            },
            "orphaned_volumes": [v.to_dict() for v in self.orphaned_volumes],
            "stale_snapshots": [s.to_dict() for s in self.stale_snapshots],
            "unattached_addresses": [a.to_dict() for a in self.unattached_addresses],
            "iam_findings": [f.to_dict() for f in self.iam_findings],
        }


@dataclass(frozen=True)
class TableRowCheck:
    table_name: str
    expected_min_rows: int
    actual_rows: int
    passed: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SnapshotVerifyResult:
    backup_id: str
    dump_path: str
    target_database: str
    checksum_expected: str
    checksum_actual: str
    checksum_valid: bool
    schema_hash_expected: str
    schema_hash_actual: str
    schema_valid: bool
    row_checks: tuple[TableRowCheck, ...]
    rto_seconds: float
    max_rto_seconds: float
    rto_within_slo: bool
    cleanup_completed: bool
    passed: bool
    failure_reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "backup_id": self.backup_id,
            "dump_path": self.dump_path,
            "target_database": self.target_database,
            "checksum_expected": self.checksum_expected,
            "checksum_actual": self.checksum_actual,
            "checksum_valid": self.checksum_valid,
            "schema_hash_expected": self.schema_hash_expected,
            "schema_hash_actual": self.schema_hash_actual,
            "schema_valid": self.schema_valid,
            "row_checks": [check.to_dict() for check in self.row_checks],
            "rto_seconds": self.rto_seconds,
            "max_rto_seconds": self.max_rto_seconds,
            "rto_within_slo": self.rto_within_slo,
            "cleanup_completed": self.cleanup_completed,
            "passed": self.passed,
            "failure_reasons": list(self.failure_reasons),
        }


@dataclass(frozen=True)
class PodWarningEvent:
    timestamp: str
    reason: str
    message: str
    count: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PodDiagnosticBundle:
    cluster: str
    namespace: str
    pod_name: str
    node_name: str
    phase: str
    qos_class: str
    primary_container: str
    restart_count: int
    termination_reason: str
    exit_code: int | None
    memory_limit: str
    cpu_limit: str
    warning_events: tuple[PodWarningEvent, ...]
    redacted_log_tail: tuple[str, ...]
    redaction_count: int
    triage_classification: str
    recommended_action: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster": self.cluster,
            "namespace": self.namespace,
            "pod_name": self.pod_name,
            "node_name": self.node_name,
            "phase": self.phase,
            "qos_class": self.qos_class,
            "primary_container": self.primary_container,
            "restart_count": self.restart_count,
            "termination_reason": self.termination_reason,
            "exit_code": self.exit_code,
            "memory_limit": self.memory_limit,
            "cpu_limit": self.cpu_limit,
            "warning_events": [e.to_dict() for e in self.warning_events],
            "redacted_log_tail": list(self.redacted_log_tail),
            "redaction_count": self.redaction_count,
            "triage_classification": self.triage_classification,
            "recommended_action": self.recommended_action,
        }
