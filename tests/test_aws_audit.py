from __future__ import annotations

import unittest
from pathlib import Path

from cloud_ops.aws_audit import (
    FixtureCloudAdapter,
    calculate_ebs_monthly_cost,
    calculate_snapshot_monthly_cost,
    evaluate_iam_policies,
    run_waste_audit,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_INVENTORY = REPO_ROOT / "sample_data" / "aws_inventory.json"


class AwsWasteAuditTests(unittest.TestCase):
    def test_ebs_monthly_cost_math_across_volume_types(self) -> None:
        self.assertEqual(calculate_ebs_monthly_cost("gp3", 500, iops=3000, throughput_mbps=125), 40.00)
        self.assertEqual(calculate_ebs_monthly_cost("gp3", 500, iops=6000, throughput_mbps=250), 60.00)
        self.assertEqual(calculate_ebs_monthly_cost("io2", 200, iops=4000), 285.00)
        self.assertEqual(calculate_ebs_monthly_cost("gp2", 300), 30.00)
        self.assertEqual(calculate_ebs_monthly_cost("gp3", 0), 0.00)

    def test_snapshot_cost_tiers(self) -> None:
        self.assertEqual(calculate_snapshot_monthly_cost(800, "standard"), 40.00)
        self.assertEqual(calculate_snapshot_monthly_cost(800, "archive"), 10.00)

    def test_sample_inventory_waste_audit_excludes_active_and_retained_resources(self) -> None:
        provider = FixtureCloudAdapter.from_json_file(SAMPLE_INVENTORY)
        report = run_waste_audit(provider, min_volume_idle_days=7, snapshot_retention_days=90)

        self.assertEqual(report.account_id, "492018374651")
        self.assertEqual(
            [v.volume_id for v in report.orphaned_volumes],
            ["vol-09c2b81e77f002io2", "vol-0f84a29c11d001gp3", "vol-03a1c77d52b003gp2"],
        )
        self.assertEqual(
            [s.snapshot_id for s in report.stale_snapshots],
            ["snap-0b99stale000001", "snap-0c77stale000002"],
        )
        self.assertEqual(
            [a.allocation_id for a in report.unattached_addresses],
            ["eipalloc-0451unattached01", "eipalloc-0892unattached02"],
        )
        self.assertEqual(report.total_monthly_waste_usd, 454.30)
        self.assertEqual(report.annualized_waste_usd, 5451.60)

    def test_include_retained_flag_surfaces_legal_hold_volumes(self) -> None:
        provider = FixtureCloudAdapter.from_json_file(SAMPLE_INVENTORY)
        report = run_waste_audit(provider, include_retained=True)
        volume_ids = {v.volume_id for v in report.orphaned_volumes}
        self.assertIn("vol-07e4f12a88c004ret", volume_ids)
        self.assertEqual(report.total_monthly_waste_usd, 534.30)

    def test_iam_wildcard_detection_ranks_critical_and_ignores_read_only_or_deny(self) -> None:
        provider = FixtureCloudAdapter.from_json_file(SAMPLE_INVENTORY)
        findings = evaluate_iam_policies(provider.list_iam_policies())

        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].policy_name, "LegacyJenkinsAdminBreakglass")
        self.assertEqual(findings[0].severity, "CRITICAL")
        self.assertEqual(findings[0].wildcard_actions, ("*",))

        self.assertEqual(findings[1].policy_name, "BroadIamAndKmsOperator")
        self.assertEqual(findings[1].severity, "HIGH")
        self.assertIn("iam:PassRole", findings[1].wildcard_actions)
        self.assertIn("kms:*", findings[1].wildcard_actions)

    def test_unattached_iam_policy_is_skipped(self) -> None:
        findings = evaluate_iam_policies(
            [
                {
                    "policy_name": "DormantPolicy",
                    "policy_arn": "arn:aws:iam::123456789012:policy/DormantPolicy",
                    "attached_principals": [],
                    "document": {
                        "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}
                    },
                }
            ]
        )
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
