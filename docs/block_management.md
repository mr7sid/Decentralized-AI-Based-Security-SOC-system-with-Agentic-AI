# IP Block Management

Update: [Real local PayNova enforcement](paynova_enforcement.md) adds the `paynova` adapter, BLOCK_APPLIED/EXECUTION_FAILED labels and explicit VERIFYING/UNBLOCK_VERIFYING states. Simulation semantics below remain available. The new adapter verifies real request denial/restoration before final success and requires no migration.

The authenticated SOC Dashboard provides `/blocks` and `/blocks/{execution UUID}` using the existing agent tables, approvals and audit trail. No schema migration or external enforcement was introduced. Application code uses real APIs; synthetic observations and injected reasoning exist only in tests.

## Analyst workflow

1. Sign in with a configured asset-scoped account. Review the stored REQUEST_BLOCK recommendation and independent policy result in Agentic AI Operations.
2. Approve with a reason in Human Approval Center, then explicitly execute with enforcer authorization.
3. Open IP block management, search/filter the register and open the source-IP link. It shows the stored incident, classification, recommendation, approval, reason, asset, timestamps and enforcement status.
4. Select Unblock on an active attributable record, enter a reason and confirm. An enforcer/admin role for that asset, session and CSRF token are required.
5. The original adapter removes and verifies the scoped state. UNBLOCKED and the analyst/time/reason/outcome are committed with permanent history.

BLOCK_SIMULATED and UNBLOCK_SIMULATED explicitly describe simulation. They never represent real firewall changes. The existing application adapter is limited to an explicitly authorized local demo application. Protected-address and dedicated-IP safety policies remain mandatory for applying blocks. There is no manual block bypass or arbitrary adapter parameter.

## API contracts

Routes below start with `/api/agent`; existing local-access, session, CSRF, asset scoping, JSON responses and error conventions apply.

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/block-management` | Active and historical lifecycle register |
| GET | `/block-management/{uuid}` | One execution's lifecycle |
| GET | `/block-management/{uuid}/history` | Stored audit events, newest first, paginated |
| POST | `/block-management/{uuid}/unblock` | Confirmed, authorized removal |

List filters: `q`, `asset_id`, `status`, `adapter`, `approval_id`, UTC `from`/`to`, `sort`, `order`, `page`, `page_size`. Status: ACTIVE, UNBLOCKED, EXPIRED, FAILED, UNKNOWN, SUPERSEDED. Adapter: simulation, application_blocklist, unknown. Sorting: created_at, source_ip, asset_id, status; asc/desc. Pages 1..10000, size 1..100. Search is a parameterized escaped literal substring of available IP/asset/reason/incident/classification fields. Unsupported/repeated/invalid inputs return 400. Missing/out-of-scope records return 404; unauthorized asset filters return 403.

Unblock body: `{"reason":"Investigation completed.","confirmed":true,"request_id":"<UUID>"}`. The optional ID identifies an attempt and should be reused after an uncertain delivery result. The dashboard retains it on uncertain retries and rotates it for a new attempt after a known failure. Successful `data` contains `record`, `result`, `duplicate`. Adapter/verification failure returns 502 with a useful error and unchanged active record. Conflicting actor/reason reuse of an attempt ID returns 409. Legacy `/blocks/{material UUID}/revoke` now requires `confirmed: true` and uses the same lifecycle.

## Persistence, concurrency and failure behavior

The material block row is current state for one asset/IP. Each execution UUID identifies a permanent lifecycle; later reblocking may reuse the material row but cannot overwrite earlier receipt/audit history. Old simulations without attributable material state are UNKNOWN. Orphan material rows remain visible without a guessed adapter or unsafe removal action. Missing actors/classifications/history are not fabricated.

Apply, expiry and removal serialize through PostgreSQL transaction advisory locks for the exact asset/IP, plus receipt/material row locks. Duplicate execute/removal returns the saved outcome without repeated enforcement. An old cycle cannot remove a later block, including one using another adapter. Removal uses the original recorded adapter even after asset configuration is disabled/changed; caller scope/role remains mandatory.

Removal and verification run inside a savepoint. Failure rolls back state changes while committing a failed-attempt audit. Outer database failure rolls back the whole transaction. Successful material state, receipt and audit commit together. Request-ID lookup uses full audit; only the latest ten attempts are retained in the convenience receipt list, with all attempts permanently in audit. No hard removal retry budget strands an active block. Expiry is distinct from analyst removal. Runtime audit privileges are append-only; administrators remain trusted custodians. No history cleanup was added.

Future external adapters require separately authorized deployment and durable reconciliation/outbox support; none were enabled or tested. No host firewall or external enforcement ran.

## Verification: 9 November 2026

Only the approved clone `127.0.0.1:5432/fyp_soc_phase6c_20261025_173838_02034dc7` was used. Tests owned random private schemas and removed those schemas after stopping their own services. The original `fyp_soc` database was not used. The clone's existing 4,766 detections/17 incidents, fingerprints and sequences were identical before/after. Pre-existing user services were not stopped.

Commands from repository root:

```powershell
python -B -u tests/run_complete_integration.py --block-dashboard
python -B -u tests/run_clone_regression.py
Set-Location frontend
npm test
npm run build
npm run test:ui
```

The dashboard runner starts actual Flask, detection nodes, worker and Vite on isolated ports/schema. It uses real React controls and HTTP requests with no frontend interception. Only the reasoning provider is injected for deterministic REQUEST_BLOCK decisions. Real model-backed node ingestion, correlation, policy, PostgreSQL, approval, execution and audit are exercised. Synthetic IP strings are evidence only: no traffic goes to them, no packet capture runs.

Results:

- Production build passed; frontend unit tests 26/26 passed.
- Existing browser regressions 66/66 passed.
- Three additional actual-dashboard cases passed: full lifecycle, failed removal, restarted-server history.
- Backend: 312 discovered; 303 passed, nine skipped, zero failures/errors. Skips are legacy service/backup checks requiring separate configuration or another database, not additional passes.
- PostgreSQL regressions cover concurrent removal, duplicate/conflicting attempts, original adapter reuse, reblock/cross-mode isolation, permissions/CSRF, invalid filters, legacy states, expiry, read-only behavior and verification failure.
- Real browser tests verify a viewer cannot unblock, confirmation/reason are mandatory, duplicate removal calls do not repeat enforcement, and failed removal remains ACTIVE with UNBLOCK_FAILED audit.

The failure browser case temporarily restricts UPDATE only on its own scratch block table. UPDATE(id) still permits row locking; the adapter's status write fails inside its savepoint. Permissions are restored before scratch cleanup. A fresh server process then reads earlier UNBLOCKED state and audit, demonstrating restart persistence. Zero real blocks were created.

Actual-service report: `logs/complete_integration_452e94920a464d338bae4bbc0c40450a/report.json`. Regression report: `logs/clone_regression_report.json`. Frontend logs: `logs/block_frontend_{build,unit,browser}.txt`.

Screenshots in `frontend/block-integration-results`: lifecycle-desktop.png, lifecycle-tablet.png, lifecycle-mobile.png, lifecycle-small-mobile.png, failed-unblock-desktop.png, server-restart-history.png. Desktop/mobile images were visually inspected. All four widths (1440/820/390/320) passed overflow/accessibility checks. Mobile history scrolls within its table.

For normal viewing, the existing guarded `start_full_soc.ps1` starts the configured clone-backed profile; open `http://127.0.0.1:5173/blocks` when its normal port is available. Stop that same profile using `stop_full_soc.ps1`. This task did not start the normal profile or change startup scripts. Configured credentials/scopes/asset authorization are required; no default login exists.

## Files changed by this task

- New backend: `backend/agent/block_lifecycle.py`, `block_management.py`, `block_routes.py`. Updated: `adapters.py`, `executor.py`, `tools.py`, `routes.py`.
- New frontend: `frontend/src/pages/BlockManagement.jsx`, `src/hooks/useAgentAction.js`. Updated: `src/App.jsx`, `src/layouts/AppLayout.jsx`, `src/pages/AgentWorkspace.jsx`, `src/hooks/useReadOnlyResource.js`, `src/services/agent.js`, `src/styles/agent.css`, `.gitignore`, `README.txt`.
- New tests: `tests/test_block_management.py`, `frontend/tests/integration/block-real.spec.js`, `block.playwright.config.js`. Updated: `tests/test_agent.py`, `tests/run_agent_e2e.py`, `tests/run_complete_integration.py`, `frontend/tests/agent.test.js`, `frontend/tests/integration/agent-real.spec.js`.
- Documentation: this file and `docs/agent_system.md`.

Existing unrelated uncommitted work was preserved. No commits, push or merge. ML artifacts, features, thresholds, correlation rules, original records and database schema were unchanged by this task.
