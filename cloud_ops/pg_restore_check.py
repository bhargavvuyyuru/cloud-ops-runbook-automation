from __future__ import annotations

import hashlib
import json
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol

from cloud_ops.models import SnapshotVerifyResult, TableRowCheck

IDENTIFIER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.]*$")


def validate_sql_identifier(identifier: str) -> str:
    if not IDENTIFIER_RE.match(identifier):
        raise ValueError(f"Invalid SQL identifier: {identifier!r}")
    return identifier


def compute_file_sha256(path: str | Path, chunk_size: int = 65536) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def compute_schema_fingerprint(columns: list[tuple[str, str, str, str, str]]) -> str:
    normalized = sorted(
        f"{schema.strip().lower()}.{table.strip().lower()}.{col.strip().lower()}:"
        f"{dtype.strip().lower()}:{nullable.strip().upper()}"
        for schema, table, col, dtype, nullable in columns
    )
    payload = "\n".join(normalized).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_pg_restore_command(
    *,
    dump_path: str | Path,
    target_database: str,
    host: str = "127.0.0.1",
    port: int = 5432,
    user: str = "postgres",
    jobs: int = 4,
) -> list[str]:
    validate_sql_identifier(target_database)
    if jobs < 1:
        raise ValueError("jobs must be >= 1")
    return [
        "pg_restore",
        "--no-owner",
        "--no-privileges",
        "--exit-on-error",
        f"--jobs={jobs}",
        f"--host={host}",
        f"--port={port}",
        f"--username={user}",
        f"--dbname={target_database}",
        str(dump_path),
    ]


@dataclass(frozen=True)
class RestoreVerificationSpec:
    backup_id: str
    dump_path: Path
    target_database: str
    expected_sha256: str
    expected_schema_hash: str
    expected_min_rows: dict[str, int]
    max_rto_seconds: float = 300.0
    host: str = "127.0.0.1"
    port: int = 5432
    user: str = "postgres"
    jobs: int = 4

    @classmethod
    def from_manifest_file(cls, manifest_path: str | Path) -> RestoreVerificationSpec:
        manifest_file = Path(manifest_path)
        raw = json.loads(manifest_file.read_text(encoding="utf-8"))
        dump_rel = Path(str(raw["dump_path"]))
        dump_path = dump_rel if dump_rel.is_absolute() else (manifest_file.parent / dump_rel).resolve()

        expected_columns = raw.get("expected_schema_columns")
        if "expected_schema_hash" in raw and raw["expected_schema_hash"]:
            schema_hash = str(raw["expected_schema_hash"])
        elif expected_columns:
            tuples = [tuple(str(part) for part in row) for row in expected_columns]
            schema_hash = compute_schema_fingerprint(tuples)  # type: ignore[arg-type]
        else:
            raise ValueError("Manifest requires expected_schema_hash or expected_schema_columns")

        return cls(
            backup_id=str(raw["backup_id"]),
            dump_path=dump_path,
            target_database=validate_sql_identifier(str(raw["target_database"])),
            expected_sha256=str(raw["expected_sha256"]).lower(),
            expected_schema_hash=schema_hash.lower(),
            expected_min_rows={
                validate_sql_identifier(str(table)): int(count)
                for table, count in dict(raw.get("expected_min_rows", {})).items()
            },
            max_rto_seconds=float(raw.get("max_rto_seconds", 300.0)),
            host=str(raw.get("host", "127.0.0.1")),
            port=int(raw.get("port", 5432)),
            user=str(raw.get("user", "postgres")),
            jobs=int(raw.get("jobs", 4)),
        )


class RestoreExecutorPort(Protocol):
    def create_ephemeral_database(self, database_name: str) -> None: ...
    def run_restore(self, command: list[str]) -> None: ...
    def query_table_row_count(self, database_name: str, table_name: str) -> int: ...
    def query_schema_columns(self, database_name: str) -> list[tuple[str, str, str, str, str]]: ...
    def drop_ephemeral_database(self, database_name: str) -> None: ...


class SubprocessPgExecutor:
    def __init__(self, host: str = "127.0.0.1", port: int = 5432, user: str = "postgres") -> None:
        self._host = host
        self._port = port
        self._user = user

    def _psql(self, database: str, sql: str) -> str:
        cmd = [
            "psql",
            "--no-psqlrc",
            "--tuples-only",
            "--no-align",
            "--set=ON_ERROR_STOP=1",
            f"--host={self._host}",
            f"--port={self._port}",
            f"--username={self._user}",
            f"--dbname={database}",
            f"--command={sql}",
        ]
        completed = subprocess.run(cmd, check=True, capture_output=True, text=True)
        return completed.stdout.strip()

    def create_ephemeral_database(self, database_name: str) -> None:
        safe_db = validate_sql_identifier(database_name)
        self._psql("postgres", f'DROP DATABASE IF EXISTS "{safe_db}";')
        self._psql("postgres", f'CREATE DATABASE "{safe_db}";')

    def run_restore(self, command: list[str]) -> None:
        subprocess.run(command, check=True, capture_output=True, text=True)

    def query_table_row_count(self, database_name: str, table_name: str) -> int:
        safe_db = validate_sql_identifier(database_name)
        safe_table = validate_sql_identifier(table_name)
        output = self._psql(safe_db, f"SELECT COUNT(*) FROM {safe_table};")
        return int(output)

    def query_schema_columns(self, database_name: str) -> list[tuple[str, str, str, str, str]]:
        safe_db = validate_sql_identifier(database_name)
        sql = (
            "SELECT table_schema, table_name, column_name, data_type, is_nullable "
            "FROM information_schema.columns "
            "WHERE table_schema NOT IN ('pg_catalog', 'information_schema') "
            "ORDER BY table_schema, table_name, ordinal_position;"
        )
        output = self._psql(safe_db, sql)
        rows: list[tuple[str, str, str, str, str]] = []
        for line in output.splitlines():
            if not line.strip():
                continue
            parts = line.split("|")
            if len(parts) == 5:
                rows.append((parts[0], parts[1], parts[2], parts[3], parts[4]))
        return rows

    def drop_ephemeral_database(self, database_name: str) -> None:
        safe_db = validate_sql_identifier(database_name)
        self._psql("postgres", f'DROP DATABASE IF EXISTS "{safe_db}" WITH (FORCE);')


class FixtureRestoreExecutor:
    """Deterministic restore executor backed by manifest simulation metadata for CI and offline drills."""

    def __init__(
        self,
        *,
        simulated_row_counts: dict[str, int],
        simulated_schema_columns: list[tuple[str, str, str, str, str]],
        simulated_duration_seconds: float = 18.4,
        restore_error: str | None = None,
    ) -> None:
        self.simulated_row_counts = dict(simulated_row_counts)
        self.simulated_schema_columns = list(simulated_schema_columns)
        self.simulated_duration_seconds = simulated_duration_seconds
        self.restore_error = restore_error
        self.created_databases: list[str] = []
        self.dropped_databases: list[str] = []
        self.executed_commands: list[list[str]] = []

    @classmethod
    def from_manifest_file(cls, manifest_path: str | Path) -> FixtureRestoreExecutor:
        raw: dict[str, Any] = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
        sim = raw.get("simulation", {})
        columns = [
            (str(r[0]), str(r[1]), str(r[2]), str(r[3]), str(r[4]))
            for r in sim.get("restored_schema_columns", raw.get("expected_schema_columns", []))
        ]
        return cls(
            simulated_row_counts={str(k): int(v) for k, v in sim.get("restored_row_counts", {}).items()},
            simulated_schema_columns=columns,
            simulated_duration_seconds=float(sim.get("simulated_rto_seconds", 18.4)),
            restore_error=sim.get("restore_error"),
        )

    def create_ephemeral_database(self, database_name: str) -> None:
        validate_sql_identifier(database_name)
        self.created_databases.append(database_name)

    def run_restore(self, command: list[str]) -> None:
        self.executed_commands.append(list(command))
        if self.restore_error:
            raise RuntimeError(self.restore_error)

    def query_table_row_count(self, database_name: str, table_name: str) -> int:
        if table_name not in self.simulated_row_counts:
            raise KeyError(f"Table {table_name!r} missing from restored database {database_name!r}")
        return self.simulated_row_counts[table_name]

    def query_schema_columns(self, database_name: str) -> list[tuple[str, str, str, str, str]]:
        return list(self.simulated_schema_columns)

    def drop_ephemeral_database(self, database_name: str) -> None:
        self.dropped_databases.append(database_name)


def verify_backup_restore(
    spec: RestoreVerificationSpec,
    executor: RestoreExecutorPort,
    *,
    clock: Callable[[], float] | None = None,
) -> SnapshotVerifyResult:
    failures: list[str] = []

    if not spec.dump_path.exists():
        return SnapshotVerifyResult(
            backup_id=spec.backup_id,
            dump_path=str(spec.dump_path),
            target_database=spec.target_database,
            checksum_expected=spec.expected_sha256,
            checksum_actual="",
            checksum_valid=False,
            schema_hash_expected=spec.expected_schema_hash,
            schema_hash_actual="",
            schema_valid=False,
            row_checks=(),
            rto_seconds=0.0,
            max_rto_seconds=spec.max_rto_seconds,
            rto_within_slo=False,
            cleanup_completed=True,
            passed=False,
            failure_reasons=(f"Backup dump file not found: {spec.dump_path}",),
        )

    actual_sha256 = compute_file_sha256(spec.dump_path)
    checksum_valid = actual_sha256.lower() == spec.expected_sha256.lower()
    if not checksum_valid:
        failures.append(
            f"SHA-256 checksum mismatch: expected {spec.expected_sha256}, got {actual_sha256}"
        )
        return SnapshotVerifyResult(
            backup_id=spec.backup_id,
            dump_path=str(spec.dump_path),
            target_database=spec.target_database,
            checksum_expected=spec.expected_sha256,
            checksum_actual=actual_sha256,
            checksum_valid=False,
            schema_hash_expected=spec.expected_schema_hash,
            schema_hash_actual="",
            schema_valid=False,
            row_checks=(),
            rto_seconds=0.0,
            max_rto_seconds=spec.max_rto_seconds,
            rto_within_slo=False,
            cleanup_completed=True,
            passed=False,
            failure_reasons=tuple(failures),
        )

    now_fn = clock or time.monotonic
    started_at = now_fn()
    db_created = False
    cleanup_completed = False
    actual_schema_hash = ""
    schema_valid = False
    row_checks: list[TableRowCheck] = []

    restore_cmd = build_pg_restore_command(
        dump_path=spec.dump_path,
        target_database=spec.target_database,
        host=spec.host,
        port=spec.port,
        user=spec.user,
        jobs=spec.jobs,
    )

    try:
        executor.create_ephemeral_database(spec.target_database)
        db_created = True
        executor.run_restore(restore_cmd)

        columns = executor.query_schema_columns(spec.target_database)
        actual_schema_hash = compute_schema_fingerprint(columns)
        schema_valid = actual_schema_hash.lower() == spec.expected_schema_hash.lower()
        if not schema_valid:
            failures.append(
                f"Schema hash mismatch: expected {spec.expected_schema_hash}, got {actual_schema_hash}"
            )

        for table_name, expected_min in sorted(spec.expected_min_rows.items()):
            try:
                actual_rows = executor.query_table_row_count(spec.target_database, table_name)
                row_ok = actual_rows >= expected_min
                if not row_ok:
                    failures.append(
                        f"Row count check failed for {table_name}: expected >= {expected_min}, got {actual_rows}"
                    )
            except Exception as exc:
                actual_rows = 0
                row_ok = False
                failures.append(f"Failed querying {table_name}: {exc}")
            row_checks.append(
                TableRowCheck(
                    table_name=table_name,
                    expected_min_rows=expected_min,
                    actual_rows=actual_rows,
                    passed=row_ok,
                )
            )
    except Exception as exc:
        failures.append(f"Restore execution failed: {exc}")
    finally:
        if db_created:
            try:
                executor.drop_ephemeral_database(spec.target_database)
                cleanup_completed = True
            except Exception as cleanup_exc:
                failures.append(f"Ephemeral database cleanup failed: {cleanup_exc}")
        else:
            cleanup_completed = True

    measured_elapsed = max(0.0, now_fn() - started_at)
    if isinstance(executor, FixtureRestoreExecutor) and clock is None:
        rto_seconds = round(executor.simulated_duration_seconds, 3)
    else:
        rto_seconds = round(measured_elapsed, 3)

    rto_within_slo = rto_seconds <= spec.max_rto_seconds
    if not rto_within_slo:
        failures.append(
            f"RTO SLO breached: restore took {rto_seconds:.2f}s (budget {spec.max_rto_seconds:.2f}s)"
        )

    passed = (
        checksum_valid
        and schema_valid
        and all(check.passed for check in row_checks)
        and rto_within_slo
        and cleanup_completed
        and not failures
    )

    return SnapshotVerifyResult(
        backup_id=spec.backup_id,
        dump_path=str(spec.dump_path),
        target_database=spec.target_database,
        checksum_expected=spec.expected_sha256,
        checksum_actual=actual_sha256,
        checksum_valid=checksum_valid,
        schema_hash_expected=spec.expected_schema_hash,
        schema_hash_actual=actual_schema_hash,
        schema_valid=schema_valid,
        row_checks=tuple(row_checks),
        rto_seconds=rto_seconds,
        max_rto_seconds=spec.max_rto_seconds,
        rto_within_slo=rto_within_slo,
        cleanup_completed=cleanup_completed,
        passed=passed,
        failure_reasons=tuple(failures),
    )
