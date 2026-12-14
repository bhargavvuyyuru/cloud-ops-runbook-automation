from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cloud_ops.pg_restore_check import (
    FixtureRestoreExecutor,
    RestoreVerificationSpec,
    build_pg_restore_command,
    compute_schema_fingerprint,
    validate_sql_identifier,
    verify_backup_restore,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_MANIFEST = REPO_ROOT / "sample_data" / "pg_backup_manifest.json"


class PgRestoreVerificationTests(unittest.TestCase):
    def test_sample_manifest_restore_passes_and_drops_ephemeral_database(self) -> None:
        spec = RestoreVerificationSpec.from_manifest_file(SAMPLE_MANIFEST)
        executor = FixtureRestoreExecutor.from_manifest_file(SAMPLE_MANIFEST)
        result = verify_backup_restore(spec, executor)

        self.assertTrue(result.passed)
        self.assertTrue(result.checksum_valid)
        self.assertTrue(result.schema_valid)
        self.assertTrue(result.rto_within_slo)
        self.assertTrue(result.cleanup_completed)
        self.assertEqual(result.failure_reasons, ())
        self.assertEqual(executor.created_databases, ["verify_ledger_20261214"])
        self.assertEqual(executor.dropped_databases, ["verify_ledger_20261214"])

    def test_corrupted_checksum_aborts_before_creating_database(self) -> None:
        base_spec = RestoreVerificationSpec.from_manifest_file(SAMPLE_MANIFEST)
        tampered_spec = RestoreVerificationSpec(
            backup_id=base_spec.backup_id,
            dump_path=base_spec.dump_path,
            target_database=base_spec.target_database,
            expected_sha256="0" * 64,
            expected_schema_hash=base_spec.expected_schema_hash,
            expected_min_rows=base_spec.expected_min_rows,
            max_rto_seconds=base_spec.max_rto_seconds,
        )
        executor = FixtureRestoreExecutor.from_manifest_file(SAMPLE_MANIFEST)
        result = verify_backup_restore(tampered_spec, executor)

        self.assertFalse(result.passed)
        self.assertFalse(result.checksum_valid)
        self.assertEqual(executor.created_databases, [])
        self.assertIn("SHA-256 checksum mismatch", result.failure_reasons[0])

    def test_row_count_shortfall_and_schema_drift_fail_but_still_cleanup_database(self) -> None:
        spec = RestoreVerificationSpec.from_manifest_file(SAMPLE_MANIFEST)
        executor = FixtureRestoreExecutor(
            simulated_row_counts={
                "public.accounts": 128450,
                "public.ledger_entries": 500,
                "public.settlement_batches": 1462,
            },
            simulated_schema_columns=[
                ("public", "accounts", "account_id", "uuid", "NO"),
            ],
            simulated_duration_seconds=35.0,
        )
        result = verify_backup_restore(spec, executor)

        self.assertFalse(result.passed)
        self.assertFalse(result.schema_valid)
        self.assertTrue(result.cleanup_completed)
        self.assertEqual(executor.dropped_databases, ["verify_ledger_20261214"])
        self.assertEqual(len(result.failure_reasons), 2)

    def test_rto_budget_breach_marks_verification_failed(self) -> None:
        spec = RestoreVerificationSpec.from_manifest_file(SAMPLE_MANIFEST)
        executor = FixtureRestoreExecutor.from_manifest_file(SAMPLE_MANIFEST)
        executor.simulated_duration_seconds = 245.0

        result = verify_backup_restore(spec, executor)
        self.assertFalse(result.passed)
        self.assertFalse(result.rto_within_slo)
        self.assertTrue(any("RTO SLO breached" in r for r in result.failure_reasons))

    def test_sql_identifier_guard_blocks_injection(self) -> None:
        with self.assertRaises(ValueError):
            validate_sql_identifier("verify_db; DROP DATABASE prod;")
        cmd = build_pg_restore_command(dump_path=Path("/tmp/a.dump"), target_database="verify_ok", jobs=2)
        self.assertIn("--exit-on-error", cmd)
        self.assertIn("--dbname=verify_ok", cmd)

    def test_schema_fingerprint_is_order_and_case_invariant(self) -> None:
        cols_a = [
            ("public", "orders", "id", "bigint", "no"),
            ("public", "orders", "total", "numeric", "yes"),
        ]
        cols_b = [
            ("PUBLIC", "ORDERS", "TOTAL", "NUMERIC", "YES"),
            ("public", "orders", "id", "bigint", "NO"),
        ]
        self.assertEqual(compute_schema_fingerprint(cols_a), compute_schema_fingerprint(cols_b))

    def test_missing_dump_file_fails_gracefully(self) -> None:
        base_spec = RestoreVerificationSpec.from_manifest_file(SAMPLE_MANIFEST)
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nonexistent.dump"
            spec = RestoreVerificationSpec(
                backup_id=base_spec.backup_id,
                dump_path=missing,
                target_database=base_spec.target_database,
                expected_sha256=base_spec.expected_sha256,
                expected_schema_hash=base_spec.expected_schema_hash,
                expected_min_rows=base_spec.expected_min_rows,
            )
            executor = FixtureRestoreExecutor.from_manifest_file(SAMPLE_MANIFEST)
            result = verify_backup_restore(spec, executor)
            self.assertFalse(result.passed)
            self.assertIn("not found", result.failure_reasons[0])


if __name__ == "__main__":
    unittest.main()
