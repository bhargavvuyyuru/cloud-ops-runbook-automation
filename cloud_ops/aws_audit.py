from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from cloud_ops.models import (
    IamFinding,
    OrphanedVolume,
    StaleSnapshot,
    UnattachedAddress,
    WasteAuditReport,
)

EBS_BASE_RATE_PER_GB_MONTH: dict[str, float] = {
    "gp3": 0.08,
    "gp2": 0.10,
    "io1": 0.125,
    "io2": 0.125,
    "st1": 0.045,
    "sc1": 0.015,
    "standard": 0.05,
}

SNAPSHOT_RATE_PER_GB_MONTH: dict[str, float] = {
    "standard": 0.05,
    "archive": 0.0125,
}

UNATTACHED_EIP_MONTHLY_USD = round(0.005 * 730, 2)

PRIVILEGE_ESCALATION_PREFIXES = (
    "iam:",
    "sts:assumerole",
    "kms:",
    "organizations:",
    "secretsmanager:",
    "ssm:getparameter",
    "ssm:putparameter",
    "ec2:runinstances",
    "lambda:createfunction",
    "lambda:updatefunctioncode",
)

READ_ONLY_ACTION_PREFIXES = (
    "describe",
    "list",
    "get",
    "head",
    "view",
)


class CloudProviderPort(Protocol):
    def account_id(self) -> str: ...
    def list_volumes(self) -> list[dict[str, Any]]: ...
    def list_snapshots(self) -> list[dict[str, Any]]: ...
    def list_active_ami_snapshot_ids(self) -> set[str]: ...
    def list_addresses(self) -> list[dict[str, Any]]: ...
    def list_iam_policies(self) -> list[dict[str, Any]]: ...


class FixtureCloudAdapter:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload

    @classmethod
    def from_json_file(cls, path: str | Path) -> FixtureCloudAdapter:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Inventory fixture root must be a JSON object")
        return cls(raw)

    def account_id(self) -> str:
        return str(self._payload.get("account_id", "000000000000"))

    def list_volumes(self) -> list[dict[str, Any]]:
        return list(self._payload.get("volumes", []))

    def list_snapshots(self) -> list[dict[str, Any]]:
        return list(self._payload.get("snapshots", []))

    def list_active_ami_snapshot_ids(self) -> set[str]:
        return set(self._payload.get("active_ami_snapshot_ids", []))

    def list_addresses(self) -> list[dict[str, Any]]:
        return list(self._payload.get("addresses", []))

    def list_iam_policies(self) -> list[dict[str, Any]]:
        return list(self._payload.get("iam_policies", []))


class Boto3Adapter:
    """Live AWS adapter loaded lazily when boto3 is installed in production."""

    def __init__(self, regions: list[str] | None = None, profile_name: str | None = None) -> None:
        try:
            import boto3  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "boto3 is required for live AWS queries. Install with 'pip install .[aws]' "
                "or pass --inventory-file for offline JSON analysis."
            ) from exc

        self._session = boto3.Session(profile_name=profile_name)
        self._regions = regions or [self._session.region_name or "us-east-1"]

    def account_id(self) -> str:
        sts = self._session.client("sts")
        return str(sts.get_caller_identity()["Account"])

    def list_volumes(self) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc)
        results: list[dict[str, Any]] = []
        for region in self._regions:
            ec2 = self._session.client("ec2", region_name=region)
            paginator = ec2.get_paginator("describe_volumes")
            for page in paginator.paginate():
                for vol in page.get("Volumes", []):
                    create_time: datetime = vol["CreateTime"]
                    age_days = max(0, int((now - create_time).total_seconds() // 86400))
                    tags = {t["Key"]: t["Value"] for t in vol.get("Tags", [])}
                    results.append(
                        {
                            "volume_id": vol["VolumeId"],
                            "region": region,
                            "state": vol["State"],
                            "volume_type": vol["VolumeType"],
                            "size_gb": int(vol["Size"]),
                            "iops": int(vol.get("Iops", 3000) or 0),
                            "throughput_mbps": int(vol.get("Throughput", 125) or 0),
                            "idle_days": age_days if not vol.get("Attachments") else 0,
                            "tags": tags,
                        }
                    )
        return results

    def list_snapshots(self) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc)
        results: list[dict[str, Any]] = []
        for region in self._regions:
            ec2 = self._session.client("ec2", region_name=region)
            paginator = ec2.get_paginator("describe_snapshots")
            for page in paginator.paginate(OwnerIds=["self"]):
                for snap in page.get("Snapshots", []):
                    start_time: datetime = snap["StartTime"]
                    age_days = max(0, int((now - start_time).total_seconds() // 86400))
                    results.append(
                        {
                            "snapshot_id": snap["SnapshotId"],
                            "region": region,
                            "volume_id": snap.get("VolumeId", "unknown"),
                            "size_gb": int(snap["VolumeSize"]),
                            "age_days": age_days,
                            "storage_tier": snap.get("StorageTier", "standard"),
                            "description": snap.get("Description", ""),
                        }
                    )
        return results

    def list_active_ami_snapshot_ids(self) -> set[str]:
        referenced: set[str] = set()
        for region in self._regions:
            ec2 = self._session.client("ec2", region_name=region)
            images = ec2.describe_images(Owners=["self"]).get("Images", [])
            for image in images:
                for mapping in image.get("BlockDeviceMappings", []):
                    ebs = mapping.get("Ebs")
                    if ebs and ebs.get("SnapshotId"):
                        referenced.add(str(ebs["SnapshotId"]))
        return referenced

    def list_addresses(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for region in self._regions:
            ec2 = self._session.client("ec2", region_name=region)
            for addr in ec2.describe_addresses().get("Addresses", []):
                tags = {t["Key"]: t["Value"] for t in addr.get("Tags", [])}
                results.append(
                    {
                        "allocation_id": addr.get("AllocationId", "eipalloc-unknown"),
                        "public_ip": addr["PublicIp"],
                        "region": region,
                        "association_id": addr.get("AssociationId"),
                        "idle_days": 0 if addr.get("AssociationId") else 30,
                        "tags": tags,
                    }
                )
        return results

    def list_iam_policies(self) -> list[dict[str, Any]]:
        iam = self._session.client("iam")
        paginator = iam.get_paginator("list_policies")
        results: list[dict[str, Any]] = []
        for page in paginator.paginate(Scope="Local", OnlyAttached=True):
            for policy in page.get("Policies", []):
                arn = policy["Arn"]
                version_id = policy["DefaultVersionId"]
                version = iam.get_policy_version(PolicyArn=arn, VersionId=version_id)["PolicyVersion"]
                entities = iam.list_entities_for_policy(PolicyArn=arn)
                principals = [
                    *(r["RoleName"] for r in entities.get("PolicyRoles", [])),
                    *(u["UserName"] for u in entities.get("PolicyUsers", [])),
                    *(g["GroupName"] for g in entities.get("PolicyGroups", [])),
                ]
                results.append(
                    {
                        "policy_name": policy["PolicyName"],
                        "policy_arn": arn,
                        "attached_principals": principals,
                        "document": version["Document"],
                    }
                )
        return results


def calculate_ebs_monthly_cost(
    volume_type: str,
    size_gb: int,
    iops: int = 0,
    throughput_mbps: int = 0,
) -> float:
    if size_gb <= 0:
        return 0.0
    normalized_type = volume_type.lower()
    base_rate = EBS_BASE_RATE_PER_GB_MONTH.get(normalized_type, 0.08)
    cost = size_gb * base_rate

    if normalized_type == "gp3":
        billable_iops = max(0, iops - 3000)
        billable_throughput = max(0, throughput_mbps - 125)
        cost += billable_iops * 0.005
        cost += billable_throughput * 0.04
    elif normalized_type in ("io1", "io2"):
        cost += max(0, iops) * 0.065

    return round(cost, 2)


def calculate_snapshot_monthly_cost(size_gb: int, storage_tier: str = "standard") -> float:
    if size_gb <= 0:
        return 0.0
    rate = SNAPSHOT_RATE_PER_GB_MONTH.get(storage_tier.lower(), 0.05)
    return round(size_gb * rate, 2)


def _as_str_list(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return [str(item) for item in raw]
    return [str(raw)]


def _is_read_only_action(action: str) -> bool:
    if action == "*":
        return False
    _, _, verb = action.partition(":")
    if not verb or verb == "*":
        return False
    verb_lower = verb.lower().rstrip("*")
    return any(verb_lower.startswith(prefix) for prefix in READ_ONLY_ACTION_PREFIXES)


def evaluate_iam_policies(policies: list[dict[str, Any]]) -> list[IamFinding]:
    findings: list[IamFinding] = []
    for policy in policies:
        policy_name = str(policy["policy_name"])
        policy_arn = str(policy["policy_arn"])
        principals = tuple(str(p) for p in policy.get("attached_principals", []))
        if not principals:
            continue

        document = policy.get("document", {})
        raw_statements = document.get("Statement", [])
        statements = [raw_statements] if isinstance(raw_statements, dict) else list(raw_statements)

        for idx, stmt in enumerate(statements):
            if str(stmt.get("Effect", "")).lower() != "allow":
                continue

            sid = str(stmt.get("Sid") or f"Statement{idx + 1}")
            actions = _as_str_list(stmt.get("Action"))
            resources = _as_str_list(stmt.get("Resource"))
            has_conditions = bool(stmt.get("Condition"))

            star_resources = tuple(r for r in resources if r == "*" or r.endswith(":*"))
            if not star_resources:
                continue

            if "*" in actions or "*:*" in actions:
                findings.append(
                    IamFinding(
                        policy_name=policy_name,
                        policy_arn=policy_arn,
                        statement_sid=sid,
                        severity="CRITICAL",
                        wildcard_actions=tuple(a for a in actions if "*" in a),
                        wildcard_resources=star_resources,
                        attached_principals=principals,
                        reason="Unrestricted administrative wildcard Action '*' on wildcard Resource '*'",
                    )
                )
                continue

            wildcard_mutating = [
                a for a in actions if "*" in a and not _is_read_only_action(a)
            ]
            high_risk_actions = [
                a
                for a in actions
                if (
                    any(a.lower().startswith(prefix) for prefix in PRIVILEGE_ESCALATION_PREFIXES)
                    and not _is_read_only_action(a)
                )
            ]

            flagged_actions = tuple(dict.fromkeys([*wildcard_mutating, *high_risk_actions]))
            if not flagged_actions:
                continue

            if any(
                a.lower().startswith(("iam:", "sts:assumerole", "kms:", "organizations:"))
                for a in flagged_actions
            ) and not has_conditions:
                severity = "HIGH"
                reason = "Privilege-sensitive or service-wide mutating permissions granted on wildcard resource without conditions"
            else:
                severity = "MEDIUM"
                reason = "Wildcard mutating actions scoped to unrestricted resource '*'"

            findings.append(
                IamFinding(
                    policy_name=policy_name,
                    policy_arn=policy_arn,
                    statement_sid=sid,
                    severity=severity,
                    wildcard_actions=flagged_actions,
                    wildcard_resources=star_resources,
                    attached_principals=principals,
                    reason=reason,
                )
            )

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (severity_rank.get(f.severity, 9), f.policy_name, f.statement_sid))
    return findings


def run_waste_audit(
    provider: CloudProviderPort,
    *,
    min_volume_idle_days: int = 7,
    snapshot_retention_days: int = 90,
    include_retained: bool = False,
    evaluated_at: str | None = None,
) -> WasteAuditReport:
    timestamp = evaluated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    orphaned_volumes: list[OrphanedVolume] = []
    for vol in provider.list_volumes():
        if str(vol.get("state", "")).lower() != "available":
            continue
        idle_days = int(vol.get("idle_days", 0))
        if idle_days < min_volume_idle_days:
            continue
        tags = {str(k): str(v) for k, v in (vol.get("tags") or {}).items()}
        if not include_retained and tags.get("ops:retain", "").lower() == "true":
            continue

        vol_type = str(vol.get("volume_type", "gp3"))
        size_gb = int(vol["size_gb"])
        iops = int(vol.get("iops", 0))
        throughput = int(vol.get("throughput_mbps", 0))
        monthly_cost = calculate_ebs_monthly_cost(vol_type, size_gb, iops=iops, throughput_mbps=throughput)
        orphaned_volumes.append(
            OrphanedVolume(
                volume_id=str(vol["volume_id"]),
                region=str(vol.get("region", "us-east-1")),
                volume_type=vol_type,
                size_gb=size_gb,
                iops=iops,
                throughput_mbps=throughput,
                idle_days=idle_days,
                monthly_cost_usd=monthly_cost,
                tags=tags,
            )
        )
    orphaned_volumes.sort(key=lambda v: (-v.monthly_cost_usd, v.volume_id))

    active_ami_snapshots = provider.list_active_ami_snapshot_ids()
    stale_snapshots: list[StaleSnapshot] = []
    for snap in provider.list_snapshots():
        snap_id = str(snap["snapshot_id"])
        if snap_id in active_ami_snapshots:
            continue
        age_days = int(snap.get("age_days", 0))
        if age_days < snapshot_retention_days:
            continue
        size_gb = int(snap["size_gb"])
        tier = str(snap.get("storage_tier", "standard"))
        monthly_cost = calculate_snapshot_monthly_cost(size_gb, tier)
        stale_snapshots.append(
            StaleSnapshot(
                snapshot_id=snap_id,
                region=str(snap.get("region", "us-east-1")),
                volume_id=str(snap.get("volume_id", "unknown")),
                size_gb=size_gb,
                age_days=age_days,
                storage_tier=tier,
                monthly_cost_usd=monthly_cost,
                description=str(snap.get("description", "")),
            )
        )
    stale_snapshots.sort(key=lambda s: (-s.monthly_cost_usd, s.snapshot_id))

    unattached_addresses: list[UnattachedAddress] = []
    for addr in provider.list_addresses():
        if addr.get("association_id"):
            continue
        tags = {str(k): str(v) for k, v in (addr.get("tags") or {}).items()}
        if not include_retained and tags.get("ops:retain", "").lower() == "true":
            continue
        unattached_addresses.append(
            UnattachedAddress(
                allocation_id=str(addr["allocation_id"]),
                public_ip=str(addr["public_ip"]),
                region=str(addr.get("region", "us-east-1")),
                idle_days=int(addr.get("idle_days", 0)),
                monthly_cost_usd=UNATTACHED_EIP_MONTHLY_USD,
                tags=tags,
            )
        )
    unattached_addresses.sort(key=lambda a: (-a.idle_days, a.allocation_id))

    iam_findings = evaluate_iam_policies(provider.list_iam_policies())

    total_monthly = round(
        sum(v.monthly_cost_usd for v in orphaned_volumes)
        + sum(s.monthly_cost_usd for s in stale_snapshots)
        + sum(a.monthly_cost_usd for a in unattached_addresses),
        2,
    )
    annualized = round(total_monthly * 12, 2)

    return WasteAuditReport(
        account_id=provider.account_id(),
        evaluated_at=timestamp,
        orphaned_volumes=tuple(orphaned_volumes),
        stale_snapshots=tuple(stale_snapshots),
        unattached_addresses=tuple(unattached_addresses),
        iam_findings=tuple(iam_findings),
        total_monthly_waste_usd=total_monthly,
        annualized_waste_usd=annualized,
    )
