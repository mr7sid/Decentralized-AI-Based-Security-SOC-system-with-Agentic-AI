# Phase 6A review and proposed fyp_soc deployment plan

This is an unexecuted plan for the existing database. Phase 6A did not connect
to `fyp_soc`, run its migration, make its backup, or modify any of its records.
The commands below require a later explicit approval. Do not run them merely
to read this document. Development tests use a separate temporary PostgreSQL
cluster and randomly named databases.

## Review findings

- The migration adds three nullable columns and a unique constraint; it does
  not update/delete old records or backfill event IDs. Transactional DDL rolls
  back a failed migration. Compatible reruns are safe. Tests verify old records,
  UUID types, nullable IDs, uniqueness, incompatible preconditions, and DDL rollback.
- An existing same-name constraint must have the right columns and allow
  distinct NULLs. The preflight now refuses `NULLS NOT DISTINCT`; it never drops
  or repairs an unexpected existing constraint. Such a repair requires approval.
- Importing the Flask app configures an engine but does not open a connection,
  create tables, or apply a migration. Environment loading is still an import-time
  file read. No application-factory redesign was needed.
- Health now probes `SELECT 1` on an independent connection: JSON HTTP 200 on
  success, JSON HTTP 503 on database failure, without connection details. This
  checks connectivity, **not schema readiness**, permissions on every table, or
  successful migration. Connection timeout is five seconds; pool wait time can
  be longer. Broken pooled connections are checked before use.
- URL construction preserves reserved characters in credentials. The ingestion
  validator rejects unsupported NUL/invalid Unicode before touching the DB.
- One ingestion commit still covers detection, correlation, incident and cached
  response. The error-recovery lookup now rolls back its read transaction even
  when it finds no completed event. Flask-SQLAlchemy also removes request-scoped
  sessions at app-context teardown.
- Source-IP advisory locks and the unique event key preserve concurrent behavior
  across app workers. Direct incident-manager callers must use the same ingestion
  transaction/locking convention; the manager is not an independently locked API.
- Status and verdict are preserved during incident updates. RESOLVED incidents
  are not reused. An unresolved incident last updated over ten processing minutes
  ago is not reused. Event timestamps govern correlation; processing time governs
  incident reuse. Earliest triggering event time is retained across updates.
- Severity uses the latest correlation result and can decrease while accumulated
  evidence remains. This is existing policy and has not been changed.
- NULL-ID records remain readable and participate in correlation after migration.
  Legacy requests are not retry-deduplicated. Raw node API retries remain outside
  central delivery idempotency; retry the original detection and UUID.

## 1. Approve the target and maintenance window

After explicit permission, confirm the exact host, port, username, server major
version, database name `fyp_soc`, and schema containing the two project tables.
Use a PostgreSQL dump client at least as new as the source server. The rehearsal
used PostgreSQL 17. Keep passwords out of command arguments, logs and Git; use a
protected PostgreSQL password file or an interactive password prompt. Never echo
the SQLAlchemy migration URL or read the application's secrets into a transcript.

Select an access-controlled backup directory outside this repository and a unique
run ID. Do not overwrite an older backup. Record Git commit/version, client/server
versions, table inventory, counts, primary-key ranges, schema/search_path, sequences,
constraints/indexes, owners, grants, extensions and relevant database settings.

Stop the backend, detection nodes/collector and any other writers for the entire
backup, verification and migration window. Keep input events buffered externally
if needed; no durable buffering has been implemented here. Do not proceed if a
consistent write-free baseline cannot be established.

In the following examples, `$sourceHost`, `$sourcePort`, `$sourceUser`, `$backup`,
and output paths must be explicitly selected after approval. Example SQL assumes
the project tables are in `public`; confirm this before using it. No host/port is
defaulted. The verification host/port must belong to a separate disposable cluster.

## 2. Export a comparison baseline and create the archive

Capture exact row counts and sorted data exports for every user table. For the
project tables, export these legacy-column queries using `psql --output`, avoiding
PowerShell pipe/redirection encoding changes. The same queries will work before
and after the additive migration. They normalize timestamps and JSON formatting
without modifying stored values.

```powershell
$detectionCopy = @'
COPY (
 SELECT id, node, source_ip, prediction, attack_type, ml_confidence, risk_score,
        triggered_rules::jsonb, timestamp AT TIME ZONE 'UTC' AS event_time_utc
 FROM public.detections ORDER BY id
) TO STDOUT WITH (FORMAT csv, HEADER true)
'@
$incidentCopy = @'
COPY (
 SELECT id, source_ip, alert_name, severity, correlation_risk_score, status, verdict,
        nodes_involved::jsonb, attack_types::jsonb, triggered_rules::jsonb,
        detection_ids::jsonb, multi_stage_attack, description,
        event_time AT TIME ZONE 'UTC' AS event_time_utc,
        alert_time AT TIME ZONE 'UTC' AS alert_time_utc,
        last_updated AT TIME ZONE 'UTC' AS last_updated_utc
 FROM public.incidents ORDER BY id
) TO STDOUT WITH (FORMAT csv, HEADER true)
'@
psql --host $sourceHost --port $sourcePort --username $sourceUser --dbname fyp_soc --no-psqlrc --set ON_ERROR_STOP=1 --command $detectionCopy --output $beforeDetections
if ($LASTEXITCODE -ne 0) { throw 'Detection baseline export failed' }
psql --host $sourceHost --port $sourcePort --username $sourceUser --dbname fyp_soc --no-psqlrc --set ON_ERROR_STOP=1 --command $incidentCopy --output $beforeIncidents
if ($LASTEXITCODE -ne 0) { throw 'Incident baseline export failed' }
pg_dump --host $sourceHost --port $sourcePort --username $sourceUser --dbname fyp_soc --format=custom --file $backup --verbose
if ($LASTEXITCODE -ne 0) { throw 'Backup failed; do not migrate' }
Get-FileHash -LiteralPath $backup -Algorithm SHA256
Get-FileHash -LiteralPath $beforeDetections -Algorithm SHA256
Get-FileHash -LiteralPath $beforeIncidents -Algorithm SHA256
```

Keep the hashes and archive size in a separate manifest. Record counts and sequence
values as well. Use the same client encoding for every comparison export. A custom
archive includes the database objects/data in scope, but not cluster roles, password
files, server configuration, or external services. Plan protected role/configuration
backups if full disaster recovery is required; ownership/grants need separate checks.

## 3. Verify the backup by restoring it elsewhere

```powershell
pg_restore --list $backup --file $archiveInventory
if ($LASTEXITCODE -ne 0) { throw 'Archive inventory failed' }
createdb --host $verifyHost --port $verifyPort --username $verifyUser --template template0 $verifyDatabase
if ($LASTEXITCODE -ne 0) { throw 'Verification database creation failed' }
pg_restore --host $verifyHost --port $verifyPort --username $verifyUser --dbname $verifyDatabase --no-owner --no-privileges --single-transaction --exit-on-error $backup
if ($LASTEXITCODE -ne 0) { throw 'Verification restore failed; do not migrate' }
```

The verification database must be newly created in the separate cluster, never
`fyp_soc`. Do not use `--clean` or overwrite an existing database. An archive listing
or SHA-256 hash alone does not prove that a backup can be restored.

Run both baseline COPY queries against the restored database using new output
paths and the verification connection arguments. Compare SHA-256 hashes with the
source exports; compare counts and all other user-table data too. Verify schema,
constraints, indexes and sequence values/next-ID safety. This restore skips owners
and privileges deliberately: it proves data/schema restoration under the test
role, not full production ACL/role recovery. Rehearse ownership/grants separately.
Keep the original archive unchanged and verify its hash again after copying it.

## 4. Rehearse the migration on the restored clone

Set `SOC_MIGRATION_DATABASE_URL` securely to the **restored clone**, with its
explicit schema/search_path. Do not load `.env` for this command. Use transaction
lock/statement timeouts appropriate to the measured clone migration; investigate
lock timeout instead of blindly retrying against a busy source.

```powershell
.\venv\Scripts\python.exe -B -m database.migrate_event_identity
if ($LASTEXITCODE -ne 0) { throw 'Migration failed; do not deploy' }
```

Verify the schema and unchanged exports as in step 6. Run legacy ingestion,
new-ID ingestion, equivalent replay, conflict, rollback and concurrency checks on
the clone only. The development temporary-cluster tests do not replace a rehearsal
against a verified copy of the actual database. Remove the migration URL from the
shell environment after use; do not log it or leave clone/production URLs confused.

## 5. Approval gate before the existing database

Stop here and obtain explicit approval naming the existing database and migration
operation. Confirm the verified archive and manifest, successful clone rehearsal,
unchanged source baseline and continued write pause. A new deployment must not
be started against the old schema. No automatic migration runs at Flask import.

Only after approval: select the source migration URL securely, confirm the intended
schema/search_path, and run the same migration command. Existing records are not
updated/deleted. DDL takes table locks; timeout/failure means stop and investigate.

## 6. Confirm migration success before resuming writers

Use a read-only verification session. The following queries assume `public`:

```sql
SELECT column_name, data_type, is_nullable
FROM information_schema.columns
WHERE table_schema = 'public' AND table_name = 'detections'
  AND column_name IN ('event_id', 'canonical_payload', 'ingestion_result')
ORDER BY column_name;

SELECT conname, pg_get_constraintdef(oid)
FROM pg_constraint
WHERE conrelid = 'public.detections'::regclass
  AND conname = 'uq_detections_node_event_id';

SELECT count(*) AS total,
       count(event_id) AS nonnull_ids,
       count(canonical_payload) AS nonnull_canonical,
       count(ingestion_result) AS nonnull_results
FROM public.detections;
SELECT count(*), min(id), max(id) FROM public.incidents;
```

Expect `event_id` UUID, both payload columns JSON, all nullable, and UNIQUE
`(node, event_id)` without `NULLS NOT DISTINCT`. Immediately after migrating a
previously unmigrated database while writers remain stopped, all three new columns
are SQL NULL for existing rows. For a rerun, compare the captured pre-migration
values instead of expecting zero non-null values.

Repeat the two COPY exports to new files using the same connection/encoding and
compare SHA-256 hashes with step 2. Counts, original field values, IDs, incident
statuses/severities/timestamps and sequences must match. Check every other user
table as appropriate. Do not test uniqueness by inserting synthetic rows into the
existing database; the clone tests cover that behavior. Start the reviewed backend,
check `/health`, then resume writers gradually and monitor errors/replays. Health
200 confirms connectivity only, not the schema checks above.

## 7. Rollback options

- Before DDL commit: the migration transaction rolls back added columns/constraint
  on failure. Keep writers stopped and verify the original schema/data baseline.
- After successful additive DDL: prefer leaving the compatible new columns and
  constraint in place while rolling back application code under approval. Returning
  from Phase 6A code to Phase 5 commit `446badd` does not require a schema rollback.
  Older pre-identity code ignores nullable fields but loses retry deduplication.
- Do not drop columns, remove IDs, rewrite records, run a destructive downgrade, or
  restore the archive over `fyp_soc`. These would discard identity/data and require
  a separately approved recovery plan.
- If recovery from backup is needed, restore into another new database, verify it,
  account for all events accepted after the backup, and obtain approval for cutover.
  A stale backup is not a lossless rollback after writers have resumed.

Keep backups, manifests and deployment logs access-controlled until recovery and
retention requirements are settled. No existing-database step above was executed
as part of Phase 6A.
