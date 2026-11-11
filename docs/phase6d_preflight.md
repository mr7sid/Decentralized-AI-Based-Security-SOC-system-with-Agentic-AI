# Phase 6D final execution checkpoint — migration NOT executed

Read-only preflight completed 2026-10-25 at 17:51:28 Asia/Karachi.
The original schema and data have not been modified. Final explicit approval
is required before executing the migration command below.

## Verified target and maintenance state

- Configured and server-confirmed target: `127.0.0.1:5432/fyp_soc`.
- PostgreSQL 17.11; schema `public`; inspection transaction read-only.
- User confirmed: start maintenance now; all writers local to this project.
- No SOC Python/Flask/collector processes or listeners on 5000/5002/5003/5004
  were found, so no service required termination. No writers were restarted.
- Other sessions connected to fyp_soc: 0. Prepared transactions: 0.
- Enabled DDL event triggers: 0.
- Ownership/SELECT privileges confirmed for both tables. The configured role is
  a superuser. Its credentials were not printed or saved.

Maintenance must remain in effect. Immediately before an approved execution,
recheck target, sessions, fingerprints and migration-file hash; stop if changed.

## Baseline and backup

- `public.detections`: 3,723 rows; sequence last value 3,723, is_called true.
- `public.incidents`: 3 rows; sequence last value 3, is_called true.
- Data fingerprints, columns, constraints, indexes and sequence states match the
  Phase 6C backup baseline exactly. No legitimate count changes were observed.
- No fresh backup was required because none of those baseline checks changed.
- Backup exists, 76,870 bytes, and its SHA-256 was recalculated successfully:

`$env:USERPROFILE\FypBackups\phase6c_20261025_173838_02034dc7\fyp_soc_before_event_identity.dump`

`fc280b98dc4437fe4a5672806d81c346813f408a40532772e10e12a58eea8435`

The retained clone `fyp_soc_phase6c_20261025_173838_02034dc7` still matches its
verified migrated state. Its restore and 12 targeted compatibility checks passed
in Phase 6C. All 210 general regression tests passed again in a separate disposable
PostgreSQL cluster during this preflight (0 failures/skips). That test cluster
was stopped and removed; the retained backup and restored clone were not deleted.

Machine-readable checkpoint:
`$env:USERPROFILE\FypBackups\phase6d_preflight_20261025_175128_8671c4c7\checkpoint.json`

## Expected approved changes

Only these additive operations, in one PostgreSQL transaction:

```sql
ALTER TABLE public.detections ADD COLUMN event_id UUID NULL;
ALTER TABLE public.detections ADD COLUMN canonical_payload JSON NULL;
ALTER TABLE public.detections ADD COLUMN ingestion_result JSON NULL;
ALTER TABLE public.detections ADD CONSTRAINT uq_detections_node_event_id
  UNIQUE (node, event_id);
```

There are no conflicting columns/constraint names. Existing rows remain SQL NULL
in all three new fields. NULL keys may repeat. No UPDATE, DELETE, backfill,
sequence advancement or incident modification is part of the migration.

## Proposed exact command — NOT executed

From D:\Fyp, after final approval and an immediate preflight recheck:

```powershell
@'
import os, runpy
from database.inspect_existing import configured_target
target = configured_target()
if (target.host, target.port, target.database) != ('127.0.0.1', 5432, 'fyp_soc'):
    raise SystemExit('Approved target mismatch; stopped.')
os.environ['SOC_MIGRATION_DATABASE_URL'] = target.render_as_string(hide_password=False)
os.environ['PGOPTIONS'] = '-csearch_path=public -clock_timeout=5000 -cstatement_timeout=120000'
runpy.run_module('database.migrate_event_identity', run_name='__main__')
'@ | & .\venv\Scripts\python.exe -B -
```

The URL is assigned in memory, not echoed or logged. The migrator uses
`engine.begin()`; all DDL commits together or rolls back on an exception. Lock
timeout is five seconds and statement timeout two minutes. A timeout/error stops
execution: do not auto-retry, start writers, or attempt a destructive downgrade.

## Verification and recovery

After approved migration, keep writers stopped. Verify unchanged legacy data
fingerprints/counts, constraints not related to the new key, indexes and sequences;
confirm UUID/JSON nullable columns and ordinary UNIQUE (node, event_id). Verify
all 3,723 existing detections have NULL in the added columns. Perform read-only
ORM/schema checks without generating synthetic events against the original DB.
Report results before end-to-end tests or restarting writers.

Before commit, a failed migration rolls back its DDL. After commit, leave additive
fields intact and stop for a recovery decision if verification fails. Do not drop
columns, remove IDs, rewrite old records or restore over fyp_soc automatically.
The verified archive can be restored into another new database and checked before
a separately approved cutover. Owner/ACL disaster recovery was not fully rehearsed
because the clone restore used --no-owner --no-privileges. Existing retained data,
backup and clone remain available; no automatic overwrite is part of this plan.

No ML models, features, correlation rules or incident policies changed. No push
or merge was performed. This document is a preparation record, not execution approval.
