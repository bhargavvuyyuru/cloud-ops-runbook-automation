# cloud-ops-runbook-automation

Python and Bash runbook automation tools for three recurring infrastructure operations tasks: auditing orphaned AWS storage and wildcard IAM policies, verifying nightly PostgreSQL backup restores against checksum and RTO targets, and collecting secret-redacted Kubernetes pod crash diagnostics for incident tickets.

## Problem statement

On-call and platform teams often maintain ad-hoc shell one-liners for cloud hygiene and incident data collection. Those scripts tend to break in predictable ways:

1. Unattached EBS volumes (`io2` and over-provisioned `gp3`), orphaned snapshots, and idle Elastic IPs accumulate silently across non-production and staging accounts while wildcard IAM policies remain attached to legacy automation roles.
2. Nightly `pg_dump` jobs report green exit codes even when backup files are truncated, schema migrations drift from expected column definitions, or full restore times exceed the service recovery time objective.
3. Incident responders paste raw `kubectl describe` and `kubectl logs` output into tickets, leaking database connection strings, bearer tokens, JWTs, and cloud access keys into issue trackers.

This repository packages all three workflows behind a zero-dependency Python standard-library core (`cloud_ops`) with pluggable boundary adapters for live infrastructure (`boto3`, `psql`/`pg_restore`, `kubectl`) and deterministic JSON fixtures for local verification and CI.

## Architecture

```mermaid
flowchart LR
    CLI["python -m cloud_ops"] --> Audit["aws_audit.py"]
    CLI --> Restore["pg_restore_check.py"]
    CLI --> Triage["k8s_triage.py"]

    Audit --> CloudPort["CloudProviderPort"]
    CloudPort --> Boto["Boto3Adapter (live AWS)"]
    CloudPort --> AwsFix["FixtureCloudAdapter (JSON)"]

    Restore --> PgPort["RestoreExecutorPort"]
    PgPort --> LivePg["SubprocessPgExecutor (psql + pg_restore)"]
    PgPort --> SimPg["FixtureRestoreExecutor (CI drill)"]

    Triage --> KubePort["KubeClientPort"]
    KubePort --> Kubectl["KubectlAdapter (live cluster)"]
    KubePort --> KubeFix["FixtureKubeAdapter (JSON)"]
    Triage --> Redact["redact_sensitive_text()"]
```

## Directory layout

```text
cloud-ops-runbook-automation/
|-- .github/workflows/ci.yml
|-- cloud_ops/
|   |-- __init__.py
|   |-- __main__.py
|   |-- aws_audit.py          # EBS/snapshot/EIP waste math + IAM wildcard analyzer
|   |-- cli.py                # argparse entrypoint (markdown and json formatters)
|   |-- k8s_triage.py         # Pod status/event/log collector + credential redactor
|   |-- models.py             # Frozen typed dataclasses for reports and receipts
|   `-- pg_restore_check.py   # SHA-256 check, pg_restore runner, schema hash, RTO timer
|-- sample_data/
|   |-- aws_inventory.json
|   |-- k8s_pod_incident.json
|   |-- pg_backup_manifest.json
|   `-- sample_backup.dump
|-- scripts/
|   |-- collect_pod_diagnostics.sh
|   `-- verify_pg_restore.sh
|-- tests/
|   |-- test_aws_audit.py
|   |-- test_cli.py
|   |-- test_k8s_triage.py
|   `-- test_pg_restore_check.py
`-- pyproject.toml
```

## Quickstart and sample output

Requires Python 3.11 or newer. No third-party packages are required to run the test suite or offline fixture workflows. Install `pip install ".[aws]"` in environments that query live AWS accounts via `boto3`.

### 1. Audit idle AWS storage, Elastic IPs, and wildcard IAM policies

```bash
python -m cloud_ops audit-waste --inventory-file sample_data/aws_inventory.json --format markdown
```

Measured output against `sample_data/aws_inventory.json`:

```markdown
# Cloud Waste & IAM Audit Report (492018374651)

- Evaluated at: `2026-12-14T17:19:28Z`
- Monthly recoverable spend: `$454.30`
- Annualized recoverable spend: `$5,451.60`
- IAM wildcard findings: `2`

## Orphaned EBS Volumes

| Volume ID | Region | Type | Size (GB) | Idle Days | Monthly Cost |
| --- | --- | --- | ---: | ---: | ---: |
| `vol-09c2b81e77f002io2` | `us-east-1` | `io2` | 200 | 19 | $285.00 |
| `vol-0f84a29c11d001gp3` | `us-east-1` | `gp3` | 500 | 34 | $60.00 |
| `vol-03a1c77d52b003gp2` | `us-west-2` | `gp2` | 300 | 45 | $30.00 |
```

Pass `--fail-on-critical-iam` in CI or scheduled security checks to exit with status code `2` when an attached IAM policy grants unrestricted `Action: "*"` on `Resource: "*"`. Volumes or addresses carrying tag `ops:retain=true` are excluded by default and surfaced only when `--include-retained` is set.

### 2. Verify PostgreSQL backup restore integrity and RTO budget

```bash
python -m cloud_ops verify-restore --manifest sample_data/pg_backup_manifest.json --format markdown
# Or via Bash wrapper (pass --live-pg to execute psql and pg_restore against PostgreSQL):
./scripts/verify_pg_restore.sh --manifest sample_data/pg_backup_manifest.json --format json
```

Measured output against `sample_data/pg_backup_manifest.json`:

```markdown
# PostgreSQL Restore Verification Receipt (PASSED)

- Backup ID: `pg-ledger-prod-20261214-0200`
- Target ephemeral DB: `verify_ledger_20261214`
- SHA-256 checksum valid: `True` (`13bf85395ae22feb...`)
- Schema fingerprint valid: `True` (`2dad8ba6d5383577...`)
- Measured RTO: `42.60s` (SLO budget `180.00s`)
- Ephemeral DB dropped: `True`

## Smoke Row-Count Checks

| Table | Expected Min Rows | Actual Rows | Status |
| --- | ---: | ---: | --- |
| `public.accounts` | 125,000 | 128,450 | **PASS** |
| `public.ledger_entries` | 4,800,000 | 4,912,300 | **PASS** |
| `public.settlement_batches` | 1,400 | 1,462 | **PASS** |
```

### 3. Collect redacted Kubernetes pod crash diagnostics

```bash
python -m cloud_ops triage-pod \
  --namespace payments-prod \
  --pod payments-ledger-worker-7d9c6b8f4-k2m9p \
  --fixture-file sample_data/k8s_pod_incident.json \
  --format markdown
```

Measured output excerpt showing termination classification and credential scrubbing:

```text
- Last termination: `OOMKilled` (exit code `137`)
- Classification: **`MEMORY_OOM_KILLED`**
- Secrets redacted before export: `6`

2026-12-14T09:41:13.019Z DEBUG [db] Connected pool to postgresql://ledger_app:[REDACTED_DB_PASSWORD]@aurora-ledger.cluster.us-east-1.rds.amazonaws.com:5432/ledger
2026-12-14T09:41:18.442Z DEBUG [http] Calling partner clearing endpoint Authorization: Bearer [REDACTED_BEARER_TOKEN]
2026-12-14T09:41:24.810Z WARN  [auth] Token refresh payload jwt=[REDACTED_JWT]
2026-12-14T09:41:39.205Z WARN  [s3] Archiving checkpoint with key [REDACTED_AWS_ACCESS_KEY] and api_key= [REDACTED_SECRET]
```

## Running tests

```bash
python -m unittest discover -s tests -v
```

All 18 behavioral tests execute in under 50 ms using only the Python standard library.

## Design trade-offs

**Protocol ports instead of mock-patching SDK internals.** `CloudProviderPort`, `RestoreExecutorPort`, and `KubeClientPort` isolate external CLI and SDK calls at the boundary. Tests exercise real cost arithmetic, IAM statement evaluation, SHA-256 verification, SQL identifier validation, cleanup `finally` semantics, and regex redaction against concrete fixtures rather than asserting on mock call counts.

**Fail-fast checksum gate before database creation.** `verify_backup_restore` streams the backup archive in 64 KiB chunks to validate its SHA-256 digest before calling `CREATE DATABASE`. Corrupted or incomplete dumps fail immediately without spinning up ephemeral catalog state, and any database created later in the run is dropped inside a `finally` block even when row-count or schema checks fail.

**Deterministic regex redaction before serialization.** `collect_pod_diagnostics` scrubs PEM private keys, `Bearer` headers, 3-part JWTs, database URI passwords, AWS access key IDs (`AKIA`/`ASIA`), and key-value secret assignments across both Kubernetes warning events and container log lines before constructing `PodDiagnosticBundle`. Callers rendering Markdown or JSON cannot accidentally emit raw credentials.
