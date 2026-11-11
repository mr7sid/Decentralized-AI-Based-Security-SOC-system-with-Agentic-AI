# Agent investigation and controlled response

Project: **Decentralized AI SOC System with Agentic AI**. Application: **SOC Dashboard**.

**9 November integration update:** use [backend_demo_verification.md](backend_demo_verification.md) for the current one-command startup/shutdown, trusted generator ingestion, automatic eligibility/coalescing, UTC fingerprints, sustained single-node scoring, provider backoff and final verification. The 7 November results below describe the initial implementation. Current clone credentials and real Groq connectivity have now been verified; the original database remains prohibited.

## Scope and current activation boundary

The implementation integrates a real LangGraph workflow, Groq structured reasoning, persisted investigations, deterministic policy, authenticated human approvals, execution receipts, and scoped application blocks. The existing detection models, correlation weights/windows, ingestion API and incident policies are unchanged. Agent registration is the only central application change. Automatic investigation is **off by default**. Approval and execution always require separate authenticated requests.

The only shared PostgreSQL database used for this work is `127.0.0.1:5432/fyp_soc_phase6c_20261025_173838_02034dc7`. The original `fyp_soc` is rejected before the agent opens a connection. Disposable tests use newly created clusters on non-production ports. No runtime account, analyst password, Groq key or asset authorization is supplied by default. Consequently, installing the code does **not** activate privileged endpoints against an inherited `.env` target.

The initial clone migration added eight `agent_*` tables and preserved its then-current 3,743 detections and 6 incidents. By the 9 November review, legitimate subsequent activity had produced 4,631 detections and 11 incidents; those records, fingerprints and sequences were preserved throughout the new work. The separately configured runtime role is now verified. Administrative owners remain deliberately refused by agent runtime permission checks. INC-6 was not retrospectively attributed or rewritten.

## Architecture

`receive_incident -> retrieve_evidence -> investigate_ip_history -> check_enforcement_status -> analyze_with_groq -> validate_policy -> choose_action -> persist_decision -> finish_or_wait_for_approval`

This is a compiled LangGraph `StateGraph` with typed state. After each stage, a guarded transaction persists the checkpoint and renews its worker lease. A reclaimed job resumes completed stages, rather than replaying a completed LLM call. Jobs use `FOR UPDATE SKIP LOCKED`, a 120-second lease, fenced ownership, and a three-attempt budget. Explicit retry is available for failed jobs below that budget. Crashed jobs are reclaimed after lease expiry; exhausted jobs fail visibly. No request thread runs the LLM.

Manual job keys combine incident version, asset configuration and bound evidence IDs. Automatic jobs use configured severity eligibility and material evidence buckets, coalescing and refreshing never-started pending snapshots. Timestamp-only changes do not create new work. UTC normalization makes fingerprints independent of connection timezone. Running/completed investigations retain their history. Source changes still invalidate old response approvals. SQLAlchemy hooks queue work **in the same transaction** as ingestion; signed controlled-event attribution now precedes correlation. Rollback removes the whole change. There is no automatic historical backfill.

Tools read real incident references and only detections explicitly attributed to the selected asset. Linked evidence is bounded at 100 rows. Suspicious IP history covers up to 100 records in the previous 24 hours (prediction `1` or risk score at least `10`), and prior jobs/approvals are bounded at 20. Truncation, missing references and inconsistent/unbound evidence are reported. This agent history is distinct from the unchanged 10-minute/60-minute correlation windows. Transactions use 3-second statements, 2-second locks and UTC.

Legacy detections have no protected-asset identity. **Matching IPs is not attribution.** Historical attribution still requires an explicitly scoped collector/admin attestation and audit. New controlled events may instead establish identity during ingestion using an authorized per-asset credential and signed detection context. This uses existing canonical JSON, not a new source schema. Neither mechanism retrospectively proves arbitrary website ownership; do not grant credentials to an untrusted source.

## Reasoning and policy

`GROQ_API_KEY` and `AGENT_ALLOW_GROQ_EVIDENCE=1` are both required to send evidence to Groq. The model defaults to `openai/gpt-oss-20b`; an operator may choose another model supporting the strict schema. Input is bounded to 48,000 UTF-8 bytes. The SDK uses the fixed Groq HTTPS endpoint, a 15-second timeout, no SDK retries, no proxy environment, and no tool calls. Worker-level transient retries are bounded and durable. LangSmith tracing is disabled in the worker.

The response must contain exactly `recommended_action`, `reasoning`, `supporting_detection_ids`, `confidence`, and `uncertainty`. Allowed actions are MONITOR, ALERT and REQUEST_BLOCK. Unknown citations, duplicate keys/IDs, extra fields, non-finite confidence and invalid JSON fail safely. Telemetry is explicitly untrusted, never executable instructions. Confidence is an LLM assessment, **not** a source threat score. Persisted provider metadata distinguishes Groq from injected test reasoning. Errors produce a failed investigation without invented reasoning, approval or enforcement.

Policy independently rejects block requests for private/reserved/loopback/multicast/allowlisted IPs, shared IPs, unknown NAT attribution, incomplete/stale/future evidence, resolved or false-positive/unknown-verdict incidents, changed incident versions, an existing active scoped block, or insufficient cited cross-node evidence. Dedicated-IP attribution requires an explicitly configured individual host, not a network wildcard. At least two meaningful events from two nodes must be supported. Current approval lifetime is 15 minutes, block lifetime 5 minutes and maximum evidence age 1 hour. These settings do not modify source detection/scoring thresholds. Unsafe REQUEST_BLOCK recommendations become ALERT with the reasons retained.

## Authentication and API

Agent access is local-only, with loopback peer/Host and approved local Origin checks. Sessions use a server secret of at least 48 characters, HttpOnly/SameSite=Strict cookies and a 20-minute lifetime. User password hashes and scopes are server configuration; there is no default user. Login requires `X-Agent-Client: dashboard`. Mutations additionally require the session's `X-CSRF-Token`. Persistent hashed login-attempt keys throttle repeated failures. Changes to configured credentials/roles/assets invalidate existing sessions. JSON bodies are bounded and reject unsupported fields.

Roles are `collector`, `investigator`, `approver`, `enforcer`, and `admin`; every role, including admin, is asset-scoped. Use separate named people for approval and execution where organizational separation is required. The implementation permits one explicitly authorized person to hold both roles; it does not enforce a two-person rule.

All routes below start with `/api/agent`:

| Method and route | Purpose / role |
| --- | --- |
| GET `/status` | Local feature/configuration readiness; no secrets |
| GET, POST, DELETE `/session` | Session state, login, logout |
| POST `/assets/{asset_id}/evidence` | Attest `detection_ids` and `attest_source_ownership: true`; collector |
| POST `/investigations` | Queue `{incident_id, asset_id}`; investigator |
| GET `/investigations` | Scoped persisted jobs |
| GET `/investigations/{uuid}` | State, evidence, decision, approval and recorded audit |
| POST `/investigations/{uuid}/retry` | Retry failed job within budget; investigator |
| GET `/approvals`, `/executions`, `/blocks`, `/audit` | Scoped stored records |
| POST `/approvals/{uuid}/approve`, `/reject` | Required `{reason}`; approver |
| POST `/approvals/{uuid}/execute` | Separate explicit execution; enforcer |
| POST `/blocks/{uuid}/revoke` | Required `{reason, confirmed: true}`; enforcer; recorded adapter |

Lists support `page` (1..10000), `page_size` (1..100), `asset_id`, and `status` where present. Audit additionally supports `entity_id`. Responses use `data` plus `meta.generated_at` and list pagination. Errors use consistent JSON with 400 validation, 401 authentication, 403 authorization, 404 missing record, 409 stale/conflicting state, 413 size, 502 failed enforcement, and 503 unready/unavailable storage. No URL/SQL/command parameter is accepted.

Approval rows are locked during decisions and execution. Equivalent retries return the existing decision/receipt; conflicting actor/reason reuse fails. Execution rechecks the incident version, asset configuration, expiry and current policy, then takes a scoped asset/IP advisory lock. A unique approval receipt prevents duplicate execution. Adapter writes run inside a savepoint; verification failure rolls them back while retaining a FAILED receipt/audit. Explicit retry is bounded to three execution attempts. A database error rolls back the enclosing transaction. Simulated receipts are never labeled enforced.

## Adapters and website onboarding

* **SimulationAdapter:** produces a durable SIMULATED receipt (`enforced: false`) and stores asset-scoped `BLOCK_SIMULATED` state. This never satisfies the real application block predicate. Removal verifies simulated state has become `UNBLOCKED`.
* **ApplicationBlocklistAdapter:** requires an explicitly authorized `local_demo` asset. Applies only its `(asset_id, target_ip)` block. `backend.agent.demo_site` checks this actual predicate before each request; blocked peers receive 403, a failed database read receives 503. Expired rows stop denying requests even if the worker is down. Manual revoke clears the predicate and records an audit entry.
* Unknown adapters are denied. No host firewall, subprocess, WAF, remote server, arbitrary URL or external website integration is implemented.

The separately authorized **PayNovaAdapter** now integrates the actual local PayNova request gate with durable HTTP-verified apply/removal and restart recovery. Only its dedicated TCP test peer 127.0.0.2 is eligible; other assets retain the existing protected-address policy. See [PayNova enforcement](paynova_enforcement.md) for architecture, security boundaries, real-Groq dashboard evidence and reproduction commands.

The authenticated dashboard includes IP block management and permanent per-execution history. See [Block Management](block_management.md) for contracts, concurrency, legacy compatibility and actual dashboard test results.

Onboard each future asset with its own ID, `event_source`, adapter authorization, narrowly scoped collector identity and analyst/enforcer scopes. Use an independent credential/secret per source. Attest only that asset's detections. Configure allowlists and explicit dedicated/shared-IP policy. Implement and test any new adapter's apply/verify/revoke boundary, credentials and deployment authorization before enabling it. No graph changes are needed. Do not infer that an IP observed on one asset may be blocked on another.

The local demo uses the actual socket peer, never a browser-supplied forwarding header. Loopback clients are policy protected. Automated Flask middleware tests inject a synthetic public peer through the test client to verify 403/expiry/unblock; no live peer-IP override endpoint exists. This verifies the supplied local application adapter, not a deployment to an external website.

## Migration and rollback

The explicit migration is `python -B -m database.migrate_agent`; it does not load `.env`. Set `SOC_AGENT_DATABASE_URL` to an operator-provided, URL-escaped **clone-owner** connection string via a secure environment mechanism. The target must be the exact approved clone. Never substitute `fyp_soc`. Migration runs transactionally under an advisory lock, validates existing agent column/uniqueness contracts, creates only missing agent tables/indexes, and is rerunnable. Incompatible existing agent schemas abort instead of being rewritten. Existing SOC tables/sequences are not migrated.

The tables are `agent_investigations`, `agent_decisions`, `agent_approvals`, `agent_executions`, `agent_blocks`, `agent_audit`, `agent_asset_evidence`, `agent_login_attempts`. There are no triggers, changes or foreign-key cascades on source tables. PostgreSQL transactional DDL rolls back on failure. The guarded clone verification compares source counts, row SHA-256 fingerprints and sequences before/after commit.

Preferred application rollback: stop the worker, set `AGENT_ENABLED=0`, restart the local backend with the same approved test target, and retain all agent/audit records. No source restore is necessary. For a newly installed **empty** test schema only, `AGENT_ALLOW_EMPTY_ROLLBACK=1` plus `python -B -m database.migrate_agent --rollback-empty` drops only these agent tables. It refuses any stored agent/audit rows. Never run this against a populated investigation history without a separate preservation decision.

### Runtime role provisioning (operator action, not executed on the shared cluster)

Use a dedicated non-owner role, e.g. `agent_runtime`, with NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION. Set its password securely through the operator's PostgreSQL client; do not paste a password into tracked SQL or command history. Connect explicitly to the clone as its owner to grant:

```sql
GRANT CONNECT ON DATABASE fyp_soc_phase6c_20261025_173838_02034dc7 TO agent_runtime;
GRANT USAGE ON SCHEMA public TO agent_runtime;
GRANT SELECT ON detections, incidents TO agent_runtime;
GRANT SELECT, INSERT, UPDATE ON agent_investigations, agent_decisions,
  agent_approvals, agent_executions, agent_blocks, agent_asset_evidence,
  agent_login_attempts TO agent_runtime;
GRANT SELECT, INSERT ON agent_audit TO agent_runtime;
```

Do not grant source INSERT/UPDATE/DELETE/TRUNCATE, schema CREATE, ownership, audit UPDATE/DELETE/TRUNCATE, inherited writer roles or broad future default privileges. Agent UUID keys require no sequence grants. Confirm effective permissions (including PUBLIC/inherited grants) before startup; runtime refuses administrative users and any role able to write source records or rewrite audit history. Agent and central backend connections may use different credentials but must resolve to the same approved database. Existing ingestion can retain its separately authorized account; do not reuse it for the agent.

## Dependencies and exact local startup

The original venv was preserved. Optional dependencies were installed under ignored `logs/agent_dependencies`: LangGraph 1.2.20 and Groq 1.7.0, with 39 pinned resolved packages in `requirements-agent.lock.txt`. A clean installation can use:

```powershell
Set-Location D:\Fyp
.\venv\Scripts\python.exe -B -m pip install --target logs/agent_dependencies -r requirements-agent.lock.txt
$env:PYTHONPATH = 'D:\Fyp\logs\agent_dependencies'
```

For each service terminal, set the same approved clone target and asset/user configuration **before import**. Do not print connection strings or put secrets in `VITE_*`. `DB_USER` and `DB_PASSWORD` below must already be populated securely with the central backend's approved clone credentials; `SOC_AGENT_DATABASE_URL` must already contain the provisioned least-privilege agent connection string. The examples intentionally provide no substitute credentials:

```powershell
Set-Location D:\Fyp
$env:PYTHONPATH = 'D:\Fyp\logs\agent_dependencies'
$env:DB_HOST = '127.0.0.1'
$env:DB_PORT = '5432'
$env:DB_NAME = 'fyp_soc_phase6c_20261025_173838_02034dc7'
$env:AGENT_DATABASE_NAME = $env:DB_NAME
$env:AGENT_ENABLED = '1'
$env:AGENT_AUTO_INVESTIGATE = '0'
if (-not $env:DB_USER -or -not $env:DB_PASSWORD -or -not $env:SOC_AGENT_DATABASE_URL) { throw 'Provision explicit clone credentials first.' }
.\venv\Scripts\python.exe -B -m backend.agent.admin check
```

Create analyst hashes using `.\venv\Scripts\python.exe -B -m backend.agent.admin hash-password` (hidden password prompts). Configure `AGENT_SESSION_SECRET` through a secure environment mechanism. Set `AGENT_USERS_JSON` with each username's `password_hash`, `roles` and `assets`. Set `AGENT_ASSETS_JSON` with actual authorized scopes. A structural template, **not an authorization to activate an asset**, is:

```json
{"site-a":{"authorized":false,"event_source":"operator-defined-source","adapter":"simulation","allowlist":[],"shared_ips":[],"dedicated_ips":[]}}
```

No default dedicated IP is supplied. Only set `authorized: true` after verifying ownership. For a deliberately authorized local application test, choose `application_blocklist` plus `local_demo: true`. A user template is `{"analyst":{"password_hash":"<generated hash>","roles":["investigator","approver"],"assets":["site-a"]}}`; add enforcer/collector only where explicitly intended. Do not leave the placeholder hash in configuration. Without the required real settings, `admin check` may report authentication false and the frontend correctly remains gated.

Once target, permissions, authentication and assets have been verified:

```powershell
# Terminal 1: central API (with central DB and agent environment above)
.\venv\Scripts\python.exe -B -m flask --app backend.app run --host 127.0.0.1 --port 5000 --no-reload

# Terminal 2: same explicit agent environment; opt in to external disclosure only after review
# GROQ_API_KEY must be securely provided; never echo it.
$env:GROQ_MODEL = 'openai/gpt-oss-20b'
$env:AGENT_ALLOW_GROQ_EVIDENCE = '1'
.\venv\Scripts\python.exe -B -m backend.agent.worker

# Terminal 3: existing frontend
Set-Location D:\Fyp\frontend
npm.cmd run dev

# Optional terminal 4: explicitly authorized local demo asset only
Set-Location D:\Fyp
$env:AGENT_DEMO_ASSET = 'operator-approved-demo-asset-id'
.\venv\Scripts\python.exe -B -m backend.agent.demo_site
```

Open `http://127.0.0.1:5173/ai-operations` or `/approvals`. Sign in, attest genuine evidence if authorized, then queue a real incident. Enable automatic investigation only after the same configuration has been tested (`AGENT_AUTO_INVESTIGATE=1` in the backend process). No automatic approval/execution is introduced. Stop each foreground test/service terminal with Ctrl+C. Never terminate unrelated PostgreSQL services or delete the clone/backups to stop the agent.

The Vite proxy permits only the fixed local backend routes; it does not expose arbitrary destinations. The frontend uses same-origin cookies/CSRF and never receives database credentials or the Groq key. Local HTTP is appropriate only for this loopback development boundary. A shared/public deployment requires HTTPS secure cookies, reviewed reverse-proxy/session handling, centrally managed analyst identity and access policy, secret management, retention controls, and authorization for each protected asset. This change is not a public deployment approval.

## Verification and artifacts

From `D:\Fyp`, with the optional PYTHONPATH above:

```powershell
.\venv\Scripts\python.exe -B -u tests/run_postgres_tests.py
.\venv\Scripts\python.exe -B -u tests/run_http_integration.py
.\venv\Scripts\python.exe -B -u tests/run_agent_e2e.py
Set-Location D:\Fyp\frontend
npm.cmd test
npm.cmd run build
npm.cmd run test:ui
```

The backend runner owns a fresh PostgreSQL cluster; no live DB URL is inherited. The end-to-end runner uses another disposable cluster, a source-read-only runtime role, real loopback Flask HTTP, the compiled LangGraph graph, and real React browser requests. Groq is mocked; INC-6 is replayed from the private clone capture, not sent to Groq. It verifies first/duplicate jobs, authenticated approval, a separate idempotent simulated receipt, unchanged source rows and zero actual blocks, then stops its services. Application middleware deny/expiry/manual-revoke and concurrency/rollback are separately verified in PostgreSQL integration tests. Browser fixture tests cover authentication, details, approval/execution separation, unavailable/offline states and scoped attribution; synthetic fixture data never ships as an application fallback.

Logs: `logs/agent_final_backend.txt`, `agent_final_unit.txt`, `agent_final_build.txt`, `agent_final_browser.txt`, `agent_final_e2e.txt`, and timestamped `logs/agent_e2e_*/report.json`. Source migration proof is `logs/agent_clone_migration.json`; private captures are `logs/agent_source_before.json` / `agent_source_after.json`. These contain private local verification artifacts and stay ignored. Source checkpoint: `logs/agent_checkpoint_20261107T065652Z`.

Final verification on 7 November 2026:

| Check | Result |
| --- | --- |
| Full backend regression after final policy test | 278 discovered: 270 passed, 8 HTTP-only tests skipped in discovery |
| Existing real three-node HTTP suite | All 8 passed separately; services and cluster stopped |
| Frontend unit tests | 25 passed, 0 failed |
| Frontend production build | Passed |
| Complete frontend browser suite | 64 passed, 0 failed |
| Focused agent rerun after top-bar wording correction | 9 passed, including four-width axe/screenshots |
| Real Flask/PostgreSQL/React agent simulation | 2 browser tests passed; source write denied; 1 idempotent simulated receipt; 0 actual blocks |
| INC-6 isolated replay | 5 real linked detections; mocked reasoning; ALERT persisted |
| Shared test clone migration/rerun | 8 agent tables and their indexes committed; source fingerprints/counts/sequences unchanged |
| Preservation | All 3 ML SHA-256 hashes and 37 protected backend source files match pre-change values |

The latest backend/HTTP combined output is `logs/agent_final_node_http.txt` and `logs/phase7_9ec1dd916d10424583896aa176272418/report.json`. The agent HTTP/browser report is `logs/agent_e2e_56edcf91e0214bf08ceaa11b902181b7/report.json`. Expected synthetic failure tracebacks in regression logs are assertions of rollback/error handling; the final result was successful. Initial migration-reflection and application-context integration failures were corrected before the passing final runs. Restricted sandbox child-process failures were rerun with approval; they were not counted as passes. There are no unresolved test failures in the recorded final runs.

Screenshots: `frontend/test-results/screenshots/agent-{investigations,detail,approvals}-{desktop,tablet,mobile,small-mobile}.png` at 1440/820/390/320 widths, plus actual-service captures in ignored `frontend/agent-integration-results/`. Automated axe checks complement visual inspection; they are not a manual screen-reader audit.

### Files introduced or integrated by this implementation

* `backend/agent/`: `__init__.py`, `state.py`, `storage.py`, `config.py`, `auth.py`, `tools.py`, `prompts.py`, `decisions.py`, `service.py`, `graph.py`, `worker.py`, `events.py`, `executor.py`, `adapters.py`, `demo_site.py`, `routes.py`, `admin.py`. Existing placeholder files were implemented in place.
* `backend/app.py`: optional agent registration only.
* `database/migrate_agent.py`, `requirements-agent.txt`, `requirements-agent.lock.txt`, this document.
* `tests/test_agent.py`, `tests/inspect_agent_clone.py`, `tests/agent_http_service.py`, `tests/run_agent_e2e.py`.
* Frontend: `src/pages/AgentWorkspace.jsx`, `src/services/agent.js`, `src/styles/agent.css`, route/layout integration in `src/App.jsx` and `src/layouts/AppLayout.jsx`, fixed proxy in `vite.config.js`, ignore rules and README.
* Frontend tests: `tests/agent.test.js`, `tests/browser/agent-fixtures.js`, `tests/browser/agent.spec.js`, existing fixture/operations/foundation expectations, `tests/integration/agent.playwright.config.js`, `agent-real.spec.js`, and the isolated Vite proxy config.

Unrelated pre-existing edits, including the Web feature-builder and startup scripts, were preserved. Nothing was committed, pushed or merged.

## Limits requiring operator action

No live Groq call was made without a key and external-evidence authorization. Mocked SDK tests verify strict request structure, rate-limit/timeout handling and safe failures, not provider availability. No external website/firewall was connected. No real analyst or clone runtime credentials were invented/provisioned. The supplied middleware must be deployed in an expressly authorized site before claiming real-world enforcement. Evidence attribution remains a privileged operator attestation until authenticated asset identity is part of source telemetry. ALERT is a persisted analyst-facing decision, not an email/SMS notification. Database audit permissions are append-only for the runtime role, but a database administrator remains trusted; this is not tamper-proof external audit storage.

Official references used for compatibility: [Groq structured outputs](https://console.groq.com/docs/structured-outputs) and [LangGraph StateGraph](https://reference.langchain.com/python/langgraph/graph/state).
