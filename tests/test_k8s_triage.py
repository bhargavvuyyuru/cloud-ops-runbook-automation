from __future__ import annotations

import unittest
from pathlib import Path

from cloud_ops.k8s_triage import (
    FixtureKubeAdapter,
    collect_pod_diagnostics,
    redact_sensitive_text,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_POD_INCIDENT = REPO_ROOT / "sample_data" / "k8s_pod_incident.json"


class K8sPodTriageTests(unittest.TestCase):
    def test_secret_redaction_scrubs_tokens_dsns_jwts_and_aws_keys(self) -> None:
        raw = (
            "Authorization: Bearer tok_test_abc123999 "
            "dsn=postgresql://admin:MyS3cr3tPass!@db.internal:5432/app "
            "key=AKIAIOSFODNN7EXAMPLE "
            "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U "
            "client_secret='top_secret_val'"
        )
        redacted, count = redact_sensitive_text(raw)
        self.assertGreaterEqual(count, 5)
        self.assertNotIn("tok_test_abc123999", redacted)
        self.assertNotIn("MyS3cr3tPass!", redacted)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", redacted)
        self.assertNotIn("dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", redacted)
        self.assertNotIn("top_secret_val", redacted)
        self.assertIn("postgresql://admin:[REDACTED_DB_PASSWORD]@db.internal:5432/app", redacted)

    def test_collect_pod_diagnostics_classifies_oomkilled_and_redacts_bundle(self) -> None:
        client = FixtureKubeAdapter.from_json_file(SAMPLE_POD_INCIDENT)
        bundle = collect_pod_diagnostics(
            client,
            namespace="payments-prod",
            pod_name="payments-ledger-worker-7d9c6b8f4-k2m9p",
            tail_lines=20,
        )

        self.assertEqual(bundle.termination_reason, "OOMKilled")
        self.assertEqual(bundle.exit_code, 137)
        self.assertEqual(bundle.restart_count, 6)
        self.assertEqual(bundle.triage_classification, "MEMORY_OOM_KILLED")
        self.assertEqual(len(bundle.warning_events), 2)
        self.assertEqual(bundle.redaction_count, 6)

        combined_output = "\n".join(
            [*bundle.redacted_log_tail, *(e.message for e in bundle.warning_events)]
        )
        self.assertNotIn("Pr0d_Sup3rS3cr3t!99", combined_output)
        self.assertNotIn("tok_test_clearing_98a7bc65de43f210", combined_output)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", combined_output)
        self.assertNotIn("partner_key_7712af901c", combined_output)


if __name__ == "__main__":
    unittest.main()
