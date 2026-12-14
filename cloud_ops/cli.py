from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from cloud_ops.aws_audit import Boto3Adapter, FixtureCloudAdapter, run_waste_audit
from cloud_ops.k8s_triage import FixtureKubeAdapter, KubectlAdapter, collect_pod_diagnostics
from cloud_ops.models import PodDiagnosticBundle, SnapshotVerifyResult, WasteAuditReport
from cloud_ops.pg_restore_check import (
    FixtureRestoreExecutor,
    RestoreVerificationSpec,
    SubprocessPgExecutor,
    verify_backup_restore,
)


def format_waste_markdown(report: WasteAuditReport) -> str:
    lines = [
        f"# Cloud Waste & IAM Audit Report ({report.account_id})",
        "",
        f"- Evaluated at: `{report.evaluated_at}`",
        f"- Monthly recoverable spend: `${report.total_monthly_waste_usd:,.2f}`",
        f"- Annualized recoverable spend: `${report.annualized_waste_usd:,.2f}`",
        f"- IAM wildcard findings: `{len(report.iam_findings)}`",
        "",
        "## Orphaned EBS Volumes",
        "",
        "| Volume ID | Region | Type | Size (GB) | Idle Days | Monthly Cost |",
        "| --- | --- | --- | ---: | ---: | ---: |",
    ]
    for vol in report.orphaned_volumes:
        lines.append(
            f"| `{vol.volume_id}` | `{vol.region}` | `{vol.volume_type}` | "
            f"{vol.size_gb} | {vol.idle_days} | ${vol.monthly_cost_usd:,.2f} |"
        )
    if not report.orphaned_volumes:
        lines.append("| _None_ | - | - | 0 | 0 | $0.00 |")

    lines.extend(
        [
            "",
            "## Stale EBS Snapshots",
            "",
            "| Snapshot ID | Region | Source Volume | Size (GB) | Age (Days) | Tier | Monthly Cost |",
            "| --- | --- | --- | ---: | ---: | --- | ---: |",
        ]
    )
    for snap in report.stale_snapshots:
        lines.append(
            f"| `{snap.snapshot_id}` | `{snap.region}` | `{snap.volume_id}` | "
            f"{snap.size_gb} | {snap.age_days} | `{snap.storage_tier}` | ${snap.monthly_cost_usd:,.2f} |"
        )
    if not report.stale_snapshots:
        lines.append("| _None_ | - | - | 0 | 0 | - | $0.00 |")

    lines.extend(
        [
            "",
            "## Unattached Elastic IPs",
            "",
            "| Allocation ID | Public IP | Region | Idle Days | Monthly Cost |",
            "| --- | --- | --- | ---: | ---: |",
        ]
    )
    for addr in report.unattached_addresses:
        lines.append(
            f"| `{addr.allocation_id}` | `{addr.public_ip}` | `{addr.region}` | "
            f"{addr.idle_days} | ${addr.monthly_cost_usd:,.2f} |"
        )
    if not report.unattached_addresses:
        lines.append("| _None_ | - | - | 0 | $0.00 |")

    lines.extend(
        [
            "",
            "## Wildcard IAM Policy Findings",
            "",
            "| Severity | Policy | Statement | Wildcard Actions | Principals |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for finding in report.iam_findings:
        actions = ", ".join(f"`{a}`" for a in finding.wildcard_actions)
        principals = ", ".join(f"`{p}`" for p in finding.attached_principals)
        lines.append(
            f"| **{finding.severity}** | `{finding.policy_name}` | `{finding.statement_sid}` | "
            f"{actions} | {principals} |"
        )
    if not report.iam_findings:
        lines.append("| _None_ | - | - | - | - |")

    return "\n".join(lines)


def format_restore_markdown(result: SnapshotVerifyResult) -> str:
    verdict = "PASSED" if result.passed else "FAILED"
    lines = [
        f"# PostgreSQL Restore Verification Receipt ({verdict})",
        "",
        f"- Backup ID: `{result.backup_id}`",
        f"- Target ephemeral DB: `{result.target_database}`",
        f"- SHA-256 checksum valid: `{result.checksum_valid}` (`{result.checksum_actual[:16]}...`)",
        f"- Schema fingerprint valid: `{result.schema_valid}` (`{result.schema_hash_actual[:16] if result.schema_hash_actual else 'n/a'}...`)",
        f"- Measured RTO: `{result.rto_seconds:.2f}s` (SLO budget `{result.max_rto_seconds:.2f}s`)",
        f"- Ephemeral DB dropped: `{result.cleanup_completed}`",
        "",
        "## Smoke Row-Count Checks",
        "",
        "| Table | Expected Min Rows | Actual Rows | Status |",
        "| --- | ---: | ---: | --- |",
    ]
    for check in result.row_checks:
        status = "PASS" if check.passed else "FAIL"
        lines.append(
            f"| `{check.table_name}` | {check.expected_min_rows:,} | {check.actual_rows:,} | **{status}** |"
        )
    if result.failure_reasons:
        lines.extend(["", "## Failure Reasons", ""])
        for reason in result.failure_reasons:
            lines.append(f"- {reason}")
    return "\n".join(lines)


def format_triage_markdown(bundle: PodDiagnosticBundle) -> str:
    lines = [
        f"# Incident Pod Diagnostic Bundle: `{bundle.namespace}/{bundle.pod_name}`",
        "",
        f"- Cluster: `{bundle.cluster}` (node `{bundle.node_name}`)",
        f"- Phase / QoS: `{bundle.phase}` / `{bundle.qos_class}`",
        f"- Primary container: `{bundle.primary_container}` (limits: CPU `{bundle.cpu_limit}`, Memory `{bundle.memory_limit}`)",
        f"- Restart count: `{bundle.restart_count}`",
        f"- Last termination: `{bundle.termination_reason}` (exit code `{bundle.exit_code}`)",
        f"- Classification: **`{bundle.triage_classification}`**",
        f"- Recommended action: {bundle.recommended_action}",
        f"- Secrets redacted before export: `{bundle.redaction_count}`",
        "",
        "## Recent Warning Events",
        "",
        "| Timestamp | Reason | Count | Message |",
        "| --- | --- | ---: | --- |",
    ]
    for ev in bundle.warning_events:
        lines.append(f"| `{ev.timestamp}` | `{ev.reason}` | {ev.count} | {ev.message} |")
    if not bundle.warning_events:
        lines.append("| - | _None_ | 0 | No warning events recorded |")

    lines.extend(["", "## Redacted Container Log Tail", "", "```text", *bundle.redacted_log_tail, "```"])
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloud_ops",
        description="Runbook automation CLI for AWS cost/IAM audits, PostgreSQL restore checks, and Kubernetes pod triage.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_parser = subparsers.add_parser(
        "audit-waste",
        help="Audit orphaned EBS volumes, stale snapshots, unattached Elastic IPs, and wildcard IAM policies.",
    )
    audit_parser.add_argument(
        "--inventory-file",
        type=Path,
        help="Path to offline AWS inventory JSON fixture. Omit to query live AWS APIs via boto3.",
    )
    audit_parser.add_argument("--regions", nargs="+", default=["us-east-1", "us-west-2"])
    audit_parser.add_argument("--profile", default=None)
    audit_parser.add_argument("--min-idle-days", type=int, default=7)
    audit_parser.add_argument("--snapshot-retention-days", type=int, default=90)
    audit_parser.add_argument("--include-retained", action="store_true")
    audit_parser.add_argument("--fail-on-critical-iam", action="store_true")
    audit_parser.add_argument("--format", choices=("markdown", "json"), default="markdown")

    restore_parser = subparsers.add_parser(
        "verify-restore",
        help="Verify a PostgreSQL backup dump checksum, schema hash, smoke row counts, and RTO budget.",
    )
    restore_parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="Path to backup restore verification manifest JSON.",
    )
    restore_parser.add_argument(
        "--live-pg",
        action="store_true",
        help="Execute live psql and pg_restore commands instead of deterministic manifest simulation.",
    )
    restore_parser.add_argument("--format", choices=("markdown", "json"), default="markdown")

    triage_parser = subparsers.add_parser(
        "triage-pod",
        help="Collect Kubernetes pod crash state, warning events, and secret-redacted log tails.",
    )
    triage_parser.add_argument("--namespace", required=True)
    triage_parser.add_argument("--pod", required=True)
    triage_parser.add_argument(
        "--fixture-file",
        type=Path,
        help="Path to captured pod diagnostic JSON fixture. Omit to query live cluster via kubectl.",
    )
    triage_parser.add_argument("--context", default=None)
    triage_parser.add_argument("--tail-lines", type=int, default=50)
    triage_parser.add_argument("--format", choices=("markdown", "json"), default="markdown")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "audit-waste":
        provider = (
            FixtureCloudAdapter.from_json_file(args.inventory_file)
            if args.inventory_file
            else Boto3Adapter(regions=args.regions, profile_name=args.profile)
        )
        report = run_waste_audit(
            provider,
            min_volume_idle_days=args.min_idle_days,
            snapshot_retention_days=args.snapshot_retention_days,
            include_retained=args.include_retained,
        )
        if args.format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(format_waste_markdown(report))

        if args.fail_on_critical_iam and any(f.severity == "CRITICAL" for f in report.iam_findings):
            return 2
        return 0

    if args.command == "verify-restore":
        spec = RestoreVerificationSpec.from_manifest_file(args.manifest)
        executor = (
            SubprocessPgExecutor(host=spec.host, port=spec.port, user=spec.user)
            if args.live_pg
            else FixtureRestoreExecutor.from_manifest_file(args.manifest)
        )
        result = verify_backup_restore(spec, executor)
        if args.format == "json":
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print(format_restore_markdown(result))
        return 0 if result.passed else 1

    if args.command == "triage-pod":
        client = (
            FixtureKubeAdapter.from_json_file(args.fixture_file)
            if args.fixture_file
            else KubectlAdapter(context=args.context)
        )
        bundle = collect_pod_diagnostics(
            client,
            namespace=args.namespace,
            pod_name=args.pod,
            tail_lines=args.tail_lines,
        )
        if args.format == "json":
            print(json.dumps(bundle.to_dict(), indent=2))
        else:
            print(format_triage_markdown(bundle))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
