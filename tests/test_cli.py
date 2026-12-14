from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from cloud_ops.cli import main

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_DIR = REPO_ROOT / "sample_data"


class CliEndToEndTests(unittest.TestCase):
    def test_audit_waste_json_and_critical_iam_exit_code(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(
                [
                    "audit-waste",
                    "--inventory-file",
                    str(SAMPLE_DIR / "aws_inventory.json"),
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["summary"]["total_monthly_waste_usd"], 454.30)

        buf_strict = io.StringIO()
        with redirect_stdout(buf_strict):
            rc_strict = main(
                [
                    "audit-waste",
                    "--inventory-file",
                    str(SAMPLE_DIR / "aws_inventory.json"),
                    "--fail-on-critical-iam",
                ]
            )
        self.assertEqual(rc_strict, 2)

    def test_verify_restore_cli_json_receipt(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(
                [
                    "verify-restore",
                    "--manifest",
                    str(SAMPLE_DIR / "pg_backup_manifest.json"),
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 0)
        receipt = json.loads(buf.getvalue())
        self.assertTrue(receipt["passed"])
        self.assertEqual(receipt["rto_seconds"], 42.6)

    def test_triage_pod_cli_markdown_output_redacts_secrets(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(
                [
                    "triage-pod",
                    "--namespace",
                    "payments-prod",
                    "--pod",
                    "payments-ledger-worker-7d9c6b8f4-k2m9p",
                    "--fixture-file",
                    str(SAMPLE_DIR / "k8s_pod_incident.json"),
                    "--format",
                    "markdown",
                ]
            )
        self.assertEqual(rc, 0)
        markdown = buf.getvalue()
        self.assertIn("MEMORY_OOM_KILLED", markdown)
        self.assertNotIn("Pr0d_Sup3rS3cr3t!99", markdown)
        self.assertIn("[REDACTED_DB_PASSWORD]", markdown)


if __name__ == "__main__":
    unittest.main()
