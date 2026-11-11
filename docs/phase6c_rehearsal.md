# Phase 6C completed rehearsal

Original database: `127.0.0.1:5432/fyp_soc`, PostgreSQL 17.11. Its data and schema
were not modified or migrated. No archive or clone was deleted.

Retained backup (76,870 bytes):
`$env:USERPROFILE\FypBackups\phase6c_20261025_173838_02034dc7\fyp_soc_before_event_identity.dump`

SHA-256: `fc280b98dc4437fe4a5672806d81c346813f408a40532772e10e12a58eea8435`

Retained clone: `fyp_soc_phase6c_20261025_173838_02034dc7` on `127.0.0.1:5432`.
Machine-readable verification is beside the backup in `verification.json`.

## Privileges and source consistency

Read-only metadata queries confirmed SELECT on both tables/sequences, table and
database ownership-role access, and permission to create the disposable database.
The configured account is a superuser; its name/password were not logged. This
proves sufficient access, not least-privilege deployment suitability. No role
or privilege changes were made.

A REPEATABLE READ READ ONLY connection exported a snapshot with
`SELECT pg_export_snapshot()`. `pg_dump --snapshot` used that same snapshot as
the source counts, deterministic data fingerprints and schema checks. The
snapshot transaction was rolled back and closed after backup. A separate final
read-only check confirmed source counts, fingerprints, schema and sequence values
still matched. No source services were stopped or configuration changed.

## Exact native command transcript

These are historical commands, not instructions to migrate the original database.
Credentials were supplied only in subprocess environment variables (`PGUSER`,
`PGPASSWORD`), never in these arguments or logs. Source dump connections used
`PGOPTIONS=-cdefault_transaction_read_only=on`. Clone creation/restore used their
own write-enabled connection settings.

```powershell
& "C:\Program Files\PostgreSQL\17\bin\pg_dump.EXE" --host 127.0.0.1 --port 5432 --dbname fyp_soc --format=custom --snapshot 00000003-00000002-1 --lock-wait-timeout=5s --no-password --file "$env:USERPROFILE\FypBackups\phase6c_20261025_173838_02034dc7\fyp_soc_before_event_identity.dump"
& "C:\Program Files\PostgreSQL\17\bin\pg_restore.EXE" --list "$env:USERPROFILE\FypBackups\phase6c_20261025_173838_02034dc7\fyp_soc_before_event_identity.dump"
& "C:\Program Files\PostgreSQL\17\bin\createdb.EXE" --host 127.0.0.1 --port 5432 --maintenance-db=postgres --template=template0 --no-password fyp_soc_phase6c_20261025_173838_02034dc7
& "C:\Program Files\PostgreSQL\17\bin\pg_restore.EXE" --host 127.0.0.1 --port 5432 --dbname fyp_soc_phase6c_20261025_173838_02034dc7 --no-owner --no-privileges --single-transaction --exit-on-error --no-password "$env:USERPROFILE\FypBackups\phase6c_20261025_173838_02034dc7\fyp_soc_before_event_identity.dump"
& "D:\Fyp\venv\Scripts\python.exe" -B -m database.migrate_event_identity
```

The last command received `SOC_MIGRATION_DATABASE_URL` for the guarded **clone**
through its environment. The secret-bearing URL was neither printed nor saved.
The source URL was never passed to the migration. The exported snapshot token
above is now expired; it cannot be reused. The orchestrator creates a fresh
snapshot and unique artifact/database names on each explicitly authorized run:

```powershell
.\venv\Scripts\python.exe -B -u -m database.rehearse_clone
```

## Verification actually performed

`database/rehearse_clone.py` contains the exact verification and test procedures.
No event contents are written to the report. For each table, rows are ordered by
primary key, represented by PostgreSQL `to_jsonb(t)::text` with UTC session time,
and hashed as UTF-8 rows with a newline separator using SHA-256. For detections,
the three newly added nullable fields are excluded to compare the original data
before and after migration. Incidents retain all original fields in the hash.

The following matched between source and restored clone before migration:

- All 3,723 detections and 3 incidents, with exact deterministic fingerprints.
- Column types, nullability and defaults; primary/other constraints and indexes.
- Sequence last values and `is_called` state.

After clone migration, counts, original-data fingerprints and public sequence
values still matched. All existing detections had SQL NULL in `event_id`,
`canonical_payload`, and `ingestion_result`. Schema inspection confirmed the
UUID/JSON nullable columns and the `(node, event_id)` uniqueness contract.

An additional read-only comparison confirmed complete public sequence settings
(`data_type`, start/min/max, increment, cycle, cache and last value) and ownership
associations to table ID columns matched source and clone.

The backup SHA-256 was recalculated at completion and remained unchanged. These
commands independently verify the retained artifact without a database connection:

```powershell
Get-Item -LiteralPath "$env:USERPROFILE\FypBackups\phase6c_20261025_173838_02034dc7\fyp_soc_before_event_identity.dump" | Select-Object Length
Get-FileHash -Algorithm SHA256 -LiteralPath "$env:USERPROFILE\FypBackups\phase6c_20261025_173838_02034dc7\fyp_soc_before_event_identity.dump"
```

## Clone compatibility tests

All 12 targeted checks passed:

1. Legacy ORM readability and baseline record counts.
2. First UUID detection ingestion.
3. Equivalent UUID replay without new evidence.
4. Conflicting key reuse returns HTTP 409.
5. Three identical genuine observations yield scores 18, 18, 33 and an incident.
6. A genuine follow-up updates the same incident.
7. Legacy requests remain non-idempotent.
8. Correlation failure rolls back the insertion.
9. Incident-processing failure rolls back both insertion and incident update.
10. Commit failure rolls back.
11. Exact 10/60-minute boundaries and exclusion of future evidence.
12. Migrated public schema readiness.

Write tests used `phase6c_validation_223ecc27d032` in the retained clone, with copies
of restored tables and data and separate sequence defaults. An outer transaction
and SQLAlchemy savepoints allowed testing application commits/rollbacks without
retaining synthetic rows. The outer transaction was rolled back. This validation
schema is retained; its private test sequences may have advanced because PostgreSQL
sequence increments are not transactional. The clone's public records, public
sequences and migrated public schema were verified unchanged by tests.

The prior general regression suite was not rerun here; these were targeted tests
against the actual restored data. No model inference accuracy claim is made.

## Remaining decisions

- The archive is restored successfully, but `--no-owner --no-privileges` means
  this rehearsal does not prove full production ACL/role disaster recovery.
- Backup and clone contain real security data and must remain access-controlled.
  Do not commit/copy the archive into Git. No credentials are included in reports.
- A separately approved maintenance window, current-source verification and
  post-migration checks are still required before touching the original schema.
- The original database is still missing the event-identity columns/constraint
  and must not be used with the migrated ingestion code until separately approved.
- No backup/clone deletion, original migration, push, merge, frontend or LangGraph
  operation was performed. Separate approval is required for any original migration.
