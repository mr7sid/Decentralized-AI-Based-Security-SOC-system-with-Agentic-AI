# Phase 5 event identity and migration

No migration is run on application startup. Do not deploy this application
against an existing database until the explicit migration has been approved
and applied to that database. No existing database was migrated during development.

## Protocol

`POST /api/detections` accepts an optional UUID string `event_id`. A new
observation gets a new UUID, even when its content matches another observation.
Delivery retries must reuse both the ID and original security-event payload.
The key is `(node, event_id)`; IDs are normalized to standard UUID strings.

- First delivery: HTTP 201, `duplicate: false`.
- Equivalent retry: HTTP 200, `duplicate: true`, original detection, correlation
  and incident snapshots. No correlation or incident writes are repeated.
- Conflicting reuse: HTTP 409. No records are changed.
- Absent/null ID: legacy behavior, HTTP 201 on every delivery. **Legacy requests
  do not receive retry deduplication.**
- Malformed identity or security fields: JSON HTTP 400.

Snapshots are historical results. A replay can return the original incident
state even when that incident has since changed; it is not a current incident view.

Canonical comparison includes node, normalized source IP, binary prediction,
attack type, finite numeric confidence/risk, sorted unique rule names, and event
time normalized to UTC. A naive event time is treated as UTC. Supplied `action`
and `risk_level` also participate. Their absence differs from their presence.
Node and attack-type strings are compared exactly. Timestamp offsets, rule
ordering/repetition, UUID letter case and equivalent numeric representations
do not make otherwise equivalent events conflict. Retry counters, delivery time,
HTTP headers and other unrecognized metadata are excluded. Payload contents
never determine identity: equivalent content with different IDs still counts.

## Sender coverage

The modular Authentication, Network and Web APIs generate a UUID for every new
detection, or propagate a supplied UUID. Their SOC clients assign a missing UUID
once on the detection object before the HTTP call. Retrying that same object
reuses the ID, including after timeouts. Keep the original serialized detection
and UUID if retrying across a process restart. No automatic retry queue is added.

Retry delivery at the central endpoint using the **original detection**. The
raw node event APIs are not idempotent: submitting a raw event again still
updates the node's existing local counters and performs inference. Propagating
an ID does not cache those raw API results, and recomputed security fields with
the same ID can correctly produce 409. No local detection behavior is changed.
The standalone legacy node demonstration scripts are not modified.

## Transactions and concurrency

Insertion, correlation, incident creation/update, canonical data and response
snapshot share one transaction and one commit. The incident manager flushes
but does not commit; callers must own the transaction. A failure anywhere,
including snapshot serialization, rolls back the complete operation. A retry
can then process the same ID normally.

PostgreSQL transaction-scoped advisory locks serialize ingestion for each source
IP, protecting incident updates across workers. A database unique constraint
also handles concurrent key reuse with conflicting source IPs. A losing insert
rolls back before looking up the winner. Replays read the saved result and release
their locks without updating an incident. The normal PostgreSQL READ COMMITTED
isolation level is used. SQLite's writer lock is used only for isolated tests.
No claim of unlimited retry retention is made if event records are later deleted
by an external retention process.

## Explicit migration (not applied to the existing database)

`database/migrate_event_identity.py` requires PostgreSQL and an existing
`detections` table. It adds nullable `event_id UUID`, `canonical_payload JSON`
and `ingestion_result JSON` columns, and the named constraint
`uq_detections_node_event_id UNIQUE (node, event_id)`. PostgreSQL permits multiple
NULL event IDs under this constraint. Existing rows retain NULL in the new columns;
no UPDATE, DELETE, DROP, backfill, or model replacement is performed.

Stop ingestion during deployment. After approval, provide the explicitly chosen
database URL through `SOC_MIGRATION_DATABASE_URL` using your normal secret handling,
then run from the repository root:

```powershell
.\venv\Scripts\python.exe -B -m database.migrate_event_identity
```

The command never loads `.env`, prints credentials, or defaults to a target.
All DDL commits together or rolls back. Rerunning checks the added column types
and constraint rather than changing existing data. The migration takes table
locks; schedule it accordingly. It does not create the project's original tables
in an empty production database. `db.create_all()` remains a test-fixture tool,
not an existing-schema migration mechanism. No destructive down migration is supplied.

## Reproducible isolated verification

```powershell
.\venv\Scripts\python.exe -B -m unittest discover -s tests -q
.\venv\Scripts\python.exe -B -u tests/run_postgres_tests.py
```

The first command runs SQLite/model tests and skips PostgreSQL-specific cases
when no test URL is set. The second starts fresh PostgreSQL data in a temporary
directory, binds a free loopback port, creates a randomly named test database,
and runs the full suite including PostgreSQL cases. Each database test also uses
a separate schema. The runner stops only its temporary server and removes its
own directory. It never loads `.env` or connects to the installed live cluster.
PostgreSQL binaries must be available on PATH, or use `SOC_TEST_POSTGRES_BIN`.
Do not set `SOC_TEST_POSTGRES_URL` to an existing/live database; let the runner
supply its fresh target. Tests do not execute security enforcement.
