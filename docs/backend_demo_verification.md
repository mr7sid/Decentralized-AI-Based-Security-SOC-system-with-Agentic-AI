# Backend, agent and demonstration integration — 9 November 2026

Project: Decentralized AI SOC System with Agentic AI.

## Start and stop

Run from PowerShell. PostgreSQL is already installed as `postgresql-x64-17`; the verified target is exclusively `127.0.0.1:5432/fyp_soc_phase6c_20261025_173838_02034dc7`.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\Fyp\start_full_soc.ps1
```

Open `http://127.0.0.1:5173`. The command starts central Flask :5000, Authentication :5002, Web :5003, Network :5004, the bounded LangGraph worker, and Vite :5173. PayNova is not started or required. It loads the existing ignored configuration without printing secrets, sets the optional dependency path, overrides the central database target to the approved clone **before importing Flask**, verifies both database connections and least-privilege agent permissions, and enables automatic investigation for these managed processes. It does not migrate any existing schema or start a new PostgreSQL server.

The existing `.env` still has `DB_NAME=fyp_soc`; it was deliberately not repointed. **Use the guarded wrapper for this demonstration.** Bare Flask commands that inherit `.env` are not the approved clone startup procedure. `AGENT_AUTO_INVESTIGATE` in `.env` remains `0`; the wrapper overrides it to `1` only in its child processes. `-ManualOnly` preserves manual investigation mode.

Readiness includes PostgreSQL/source schema, authenticated agent storage, three loaded model artifacts, node HTTP health, frontend HTTP, and a fresh worker heartbeat. A second start of an already healthy managed profile verifies it and creates no new processes. Occupied ports without a matching managed registry cause an error; unrelated processes are never killed or adopted. Old `start_soc.ps1` services must be stopped with their matching old shutdown command before using those same ports.

```powershell
# Check the managed services
Set-Location D:\Fyp
.\venv\Scripts\python.exe -B -m backend.testing.managed status

# Stop only this managed run; leave PostgreSQL and unrelated processes running
powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\Fyp\stop_full_soc.ps1
```

The original `start_soc.ps1` and `stop_soc.ps1` are byte-for-byte unchanged. New scripts are wrappers around the guarded manager. The manager stores process IDs **and Windows creation times**, checks that processes are still active, and retains any failed shutdown entries for a safe retry. Service logs and non-secret process/configuration manifests are under ignored `logs/managed-soc/<profile>/`.

If PostgreSQL is unavailable, inspect `Get-Service postgresql-x64-17` and make sure the authorized local service and clone are available. No database server, cluster, migration, restore or record reset is silently created. Dependencies must already exist in `venv`, `frontend/node_modules`, and `logs/agent_dependencies`; startup does not install/upgrade packages.

Live capture is **off** by default. `-Capture` is an explicit operator opt-in and requires elevation, Scapy and a functioning Npcap environment. Capture was not executed during this work. A running collector does not establish asset ownership of arbitrary observed traffic; existing attribution safeguards still apply. No firewall or host blocking is enabled.

## Standalone generator

```powershell
Set-Location D:\Fyp
.\venv\Scripts\python.exe -B -m backend.testing.demo_runner --scenario normal
.\venv\Scripts\python.exe -B -m backend.testing.demo_runner --scenario auth --count 25
.\venv\Scripts\python.exe -B -m backend.testing.demo_runner --scenario web
.\venv\Scripts\python.exe -B -m backend.testing.demo_runner --scenario network
.\venv\Scripts\python.exe -B -m backend.testing.demo_runner --scenario cross
.\venv\Scripts\python.exe -B -m backend.testing.demo_runner --scenario agent
.\venv\Scripts\python.exe -B -m backend.testing.demo_runner --scenario approval
```

`--scenario all` runs all seven. Each invocation has a unique run UUID. Each scenario receives a distinct documentation IPv6 identity, and each observation gets a distinct event UUID. All HTTP requests go to the local node endpoints. SQL, packet injection, external target requests and direct detection/incident inserts do not exist in this tool. Network scenarios submit synthetic aggregate flow features, not captured/generated packets.

Defaults: normal = one event per node; Authentication = 25 failures; Web = 5 dual-pattern failed requests; Network = 3 attack-indicating flow records. Cross/agent/approval combine three Network flows, 25 Authentication events and five Web events. `--count` changes the scenario count (or the Authentication count for combined scenarios); allowed range 1..50. `--interval` is .05..5 seconds. `--timeout` is 1..300 seconds, default 90. Timing is wall-clock and results depend on the unchanged models, existing feature state and configured scoring rules. Observed results are shown separately from expectations.

The generator prompts once for an existing analyst username and hidden password to retrieve agent results. It does not know or invent existing analyst passwords. Automation may supply `SOC_DEMO_USERNAME` and `SOC_DEMO_PASSWORD` through a secure process environment; never pass passwords on the command line. `--no-agent-wait` submits events and prints node/incident results without signing in, but cannot establish agent completion. `--asset` and `--profile` select an explicitly authorized asset and managed run.

Reports include event/detection IDs, nodes, predictions, unchanged model risk, rules, feature counts, incident IDs, SOC correlation scores, investigation status, errors and reasoning provider. Reports under ignored `logs/demo-<run-id>.json` contain only the controlled demonstration's results. Failed/time-limited investigations cause a nonzero CLI exit rather than an invented success.

### Trusted asset identity

The existing authorized `local-soc` simulation asset received a new random `ingestion_key` in the ignored `.env`. No database setting, Groq key, analyst account, dedicated-IP attestation or enforcement permission was changed. The credential was not printed. The idempotent operator helper is:

```powershell
.\venv\Scripts\python.exe -B -m backend.testing.configure_demo --asset local-soc
```

It refuses new/unauthorized/non-simulation assets and refuses to write a non-ignored `.env`. Do not share that file. Rotation should be deliberate; asset configuration changes invalidate pending response approvals.

Controlled events carry `asset_context` containing asset ID, configured event source, `synthetic: true`, and run UUID. Nodes require the matching asset Bearer credential **before** processing them, and sign the resulting detection using HMAC-SHA256 over the complete detection. The central service verifies the signature, includes the context in canonical UUID conflict comparison, and inserts the evidence binding and audit entry **before correlation and incident processing, in the same transaction**. Rollback removes the detection, attribution, audit and outbox change together. Repeated delivery of the same UUID does not bind or queue again. Unsigned/tampered attribution is rejected; matching IPs never establish ownership.

Legacy requests still work without attribution. Existing historical records are not retrospectively trusted or rewritten. Metadata lives in existing canonical JSON; no new source columns or schema migration were required.

## Confirmed causes and fixes

1. **INC-6 attribution:** five linked detections (3739..3743) existed but no asset binding existed. Evidence retrieval correctly refused to assume ownership. Ingestion-time signed attribution solves this for new controlled events. Empty authorized evidence now produces a persisted, explicitly **non-LLM** ALERT with zero confidence and an evidence-gap explanation, never a block proposal or fabricated model result.
2. **Historical ValueError was under-recorded:** the old saved state has only `ValueError` after four stages. Its exact provider/validation cause cannot be recovered honestly. An empty-evidence live synthetic probe succeeded, so missing evidence alone was not proven to cause the old exception. New failures record the stage, safe error code, exception class, HTTP status and retry time where available, without provider bodies, keys or telemetry dumps.
3. **Timezone-dependent fingerprints:** equivalent instants with `+05:00` versus `+00:00` hashed differently between ingestion and worker connections, falsely marking automatic proposals stale. A saved regression failed before the fix. UTC normalization now makes fingerprints stable; timestamp values in stored source records are not changed.
4. **Pending snapshots inside an eligibility bucket:** suppression of new jobs also left never-started jobs with older evidence fingerprints. Pending snapshots now refresh to the latest legitimately bound evidence. They coalesce without adding jobs or rewriting running/completed investigations.
5. **Provider robustness:** model input now projects necessary assessment fields, avoids duplicate linked events in history, and bounds prior context. Full evidence remains in persisted checkpoints. GPT-OSS uses low reasoning effort and a configurable 1,536-token completion budget by default. Strict output/citation validation remains mandatory. Transient provider failures use durable bounded backoff; rate-limit cooldown applies across the worker queue. At most three attempts are permitted. A provider size/schema/credential failure remains explicit, not an automatic approval.
6. **Windows lifecycle reliability:** heartbeat replacement can temporarily fail when another reader/AV holds the file. Bounded replacement retries prevent a transient sharing violation from killing the worker. Windows process checks now inspect exit state as well as creation time, so a terminated process whose handle remains open is not falsely reported alive.
7. **Dashboard flashing:** both polling hooks cleared successful data and mounted skeletons on every refresh. They now retain the same-key successful view during the request. Failures/offline events and query-key changes still clear obsolete data. Keyboard input, selected approval details and DOM identity are covered by browser tests. No full-page reload, theme change or page reorganization was introduced.
8. **Connection-target overrides:** URI query parameters could override an otherwise approved host/database path. A no-connection regression reproduced that guard gap; target-changing query parameters are now rejected before connection. The currently configured runtime URL passes the final guard.

INC-6's old failed job was not silently altered, rebound or retried. A final read-only check confirmed FAILED/attempts2 and a compatible current incident fingerprint. Its original generic failure remains historical evidence. A retry or fresh investigation uses the corrected fingerprint logic and explicit evidence-gap outcome. Legitimate historical attribution still requires an authorized collector's audited attestation; a matching IP is insufficient.

## Automatic investigation

`AGENT_AUTO_SEVERITIES=HIGH,CRITICAL` by default. `AGENT_AUTO_EVIDENCE_BATCH=5` groups new bound evidence; severity, score bands, node/rule changes, verdict and status contribute to eligibility versions. First eligible incidents enqueue transactionally. Timestamp-only updates do not create jobs. Never-started pending work is coalesced/refreshed; running and completed records retain their history. Material changes create follow-up work. This is bounded processing, not one LLM call per login attempt.

The worker runs outside ingestion, stores each stage, uses fenced 120-second leases and `SKIP LOCKED`, and reclaims expired work. Provider rate-limit backoff is 60 seconds; other transient network/service backoff is 20 seconds, with a three-attempt maximum. Durable pending retry times survive worker restart. No automatic approval or automatic execution exists.

The managed startup enables this tested mechanism only for its explicit clone processes. Authentication/asset scopes and Groq evidence-transfer opt-in are still required. Startup health verifies a functioning service/database path, not a permanent guarantee of external provider availability; provider failures remain visible on jobs.

## Single-node SOC scoring

ML artifacts, feature order/preprocessing, node model thresholds and existing detection rules remain unchanged. **ML risk is not model confidence or the final SOC score.** Existing cross-node weights, severity mapping, attack chain, 10-minute active window and 60-minute history are preserved. The following new floor is applied to the existing score, with a final cap of 100:

| Node | New sustained-evidence requirement | SOC floor |
| --- | --- | --- |
| Authentication | Actual failed-event metadata; >=90% failures among **all** attempts; brute-force rule; 10 / 20 / 25 failures inside 120 event-time seconds | 75 / 90 / 100 |
| Web | At least five observations containing both existing SQLi/XSS and traversal rules, corroborated by ML or the existing repeated-failed-request rule, inside 120 seconds | 100 |
| Network | At least three prediction-1, risk>=85 flows; a validated Network attack rule; either two attack rules or ML confidence>=.9, inside 120 seconds | 100 |

Lifetime Authentication model counters are not reset or reinterpreted. The new floor counts genuine stored failures in its separate bounded event-time window. It does not count UUID retries as new activity. Successes remain in the failure-ratio denominator. A single unusual URL, ordinary burst without validated attack rules, or a few failures cannot reach critical through this new floor. Once evidence leaves the narrow window it cannot keep increasing this floor indefinitely.

Configuration: `SOC_SUSTAINED_WINDOW_SECONDS` (default120, allowed30..600), `SOC_AUTH_SUSTAINED_HIGH_COUNT` (10), `SOC_AUTH_SUSTAINED_CRITICAL_COUNT` (20), `SOC_AUTH_SUSTAINED_MAX_COUNT` (25), `SOC_WEB_SUSTAINED_CRITICAL_COUNT` (5), `SOC_NETWORK_SUSTAINED_CRITICAL_COUNT` (3). Authentication thresholds must be ordered; settings are validated before managed startup. Existing severity thresholds remain LOW<30, MEDIUM>=30, HIGH>=60, CRITICAL>=80.

The actual live test produced Authentication SOC scores 3, 65, 75, 90, 100 after 1, 5, 10, 20, 25 attempts respectively. Earlier values can vary with unchanged model features/time of day. The defined sustained floor, not fabricated predictions, caused the final escalation. Single-node critical scoring does **not** remove the stricter cross-node/dedicated-address human-response policy.

## Approvals and simulation

The default documentation addresses are protected. The live Groq approval scenario therefore correctly produced ALERT and no pending block proposal. To request an interactive simulation action, the target must already be an explicitly attested dedicated address of that authorized **simulation** asset; never add such an attestation just to silence a refusal.

```powershell
# Only when the chosen asset/target is independently configured and authorized:
.\venv\Scripts\python.exe -B -m backend.testing.demo_runner --scenario approval --simulation-target <configured-address> --approval-action approve --execute-simulation
# Or use --approval-action reject without --execute-simulation
```

The CLI does not force an LLM recommendation. If policy or the model does not propose a block, it reports that result. Approval and execution remain separate server-authorized operations. Simulation never inserts an active block. Existing application-blocklist tests still cover expiry/manual revoke; no external website/firewall was connected here.

## Verification commands and actual outcomes

All PostgreSQL verification used **only the named clone**, with randomly named private schemas. No test detection or incident was directly inserted by the generator. The complete live test created its empty test tables in a new schema, then submitted every event through the real nodes. Its temporary role grants were confined to that schema and removed when the test-owned schema was dropped. No server-wide role was created.

```powershell
Set-Location D:\Fyp
.\venv\Scripts\python.exe -B -u tests/run_clone_regression.py
# Explicit external evidence authorization + configured key required; synthetic data only
.\venv\Scripts\python.exe -B -u tests/run_complete_integration.py --live-groq
# Actual HTTP approval/rejection; reasoning explicitly mocked in this test mode
.\venv\Scripts\python.exe -B -u tests/run_complete_integration.py --simulation-approvals
# Startup/shutdown only; no Groq request
.\venv\Scripts\python.exe -B -u tests/run_complete_integration.py --lifecycle-only
Set-Location D:\Fyp\frontend
npm.cmd test
npm.cmd run build
npm.cmd run test:ui
```

| Verification | Actual result |
| --- | --- |
| Full backend regression | 300 discovered; 291 passed, 9 explicitly skipped; zero failures/errors |
| Real ML/node HTTP/Groq/background worker | All seven scenarios passed; 75 detections stored and attributed; 8 real Groq decisions; zero real blocks |
| Normal activity | Three events; maximum SOC score 0; no unjustified incident |
| Auth/Web/Network/cross-node activity | Each reached SOC score100; eligible jobs completed and persisted explanations |
| Actual HTTP human-response simulation | Approval and rejection passed; equivalent decisions and simulated execution were idempotent; rejected execution returned409; protected address created no approval |
| Actual worker process recovery | A test worker exited with code37 after four committed stages; a fresh process reclaimed the expired test lease, resumed, and reached WAITING_APPROVAL on attempt2 |
| PowerShell wrappers | Real startup, healthy duplicate-start refusal, frontend proxy and shutdown verified in isolated profiles |
| Frontend | 25 unit tests, 66 browser tests and production build passed; in-flight DOM/input preservation tested |
| Historical source preservation | 4,631 public detections and11 incidents, deterministic fingerprints and sequences unchanged |
| ML preservation | All three original SHA-256 hashes unchanged |

Nine skips are explicit: eight older HTTP-suite cases require a different runner/database naming policy, and one legacy archive/restore test creates a second database forbidden by this task. They are not counted as passes. New real HTTP/worker tests run separately against private schemas in the approved clone. SQLite in-memory unit tests create no external records.

Live report: `logs/complete_integration_145b313e287542c58a9c60d66a65bd71/report.json`. HTTP approval and fresh-process recovery report: `logs/complete_integration_f8299b73d8d84073836bd60f03e035c4/report.json` (reasoning explicitly mocked for this simulation). Recovery fault injection expires only the new test job's lease instead of waiting two minutes; source detections/incidents are unchanged. Full regression report: `logs/clone_regression_report.json`. Logs: `complete_clone_regression.txt`, `complete_live_integration.txt`, `complete_approval_http.txt`, `integration_frontend_{unit,build,browser}.txt`. Source checkpoint: `logs/integration_checkpoint_20261109T094910Z`. Initial provider HTTP, pending-snapshot/timezone, and Windows heartbeat failures were investigated and corrected before successful reruns; failed runs were not claimed as passes.

## Files changed in this task

Modified application files:

* `backend/ingestion.py`
* `backend/agent/{config,decisions,events,graph,prompts,service,state,storage,tools,worker}.py`
* `backend/correlation/engine.py`
* `backend/nodes/{auth,network,web}/{app,soc_client}.py`
* `frontend/src/hooks/{useCommandCenter,useReadOnlyResource}.js`
* `frontend/src/services/commandCenter.js`
* `frontend/src/pages/{CommandCenter,DetectionExplorer,IncidentManagement,NodeMonitoring}.jsx`
* `frontend/vite.config.js`, `frontend/README.txt`, `docs/agent_system.md`
* Ignored `.env`: one ingestion credential added to the already authorized simulation asset; secrets not included in Git/reports.

Added application/operator files:

* `backend/agent/{ingestion_identity,errors}.py`
* `backend/correlation/escalation.py`, `backend/nodes/forwarding.py`
* `backend/testing/{__init__,safety,configure_demo,demo_runner,managed,service}.py`
* `start_full_soc.ps1`, `stop_full_soc.ps1`, this document.

Tests added: `tests/{test_demo_integration,run_clone_regression,run_complete_integration,recovery_worker}.py`. Existing tests updated: `tests/test_agent.py`, `tests/test_dashboard.py` (explicit clone/private-schema guards); `frontend/tests/commandCenter.test.js`; `frontend/tests/browser/{agent,command-center,detections,incidents}.spec.js` (in-place polling and retained failure/offline clearing).

No trained model, feature builder, existing rule module, incident manager, database model, original startup script, dependency manifest or CSS/theme file was modified in this task. Pre-existing unrelated changes, including the user's Web feature-builder edit, were preserved. No commit, push or merge was performed.

## Remaining boundaries

Public/shared deployment, real firewall/WAF integration and external application enforcement are not enabled or certified. Live capture remains opt-in and untested. Provider quotas/outages can delay/fail a job despite healthy local services; backoff is bounded and visible. An existing analyst password remains necessary for interactive privileged reads/actions; the tool never derives one from a stored hash. Existing failed jobs remain historical records; fresh investigations use canonical fingerprints. Test-owned schemas are removed by the verification runner only after its services stop; managed presentation startup/shutdown never deletes historical records, schemas or databases.

Compatibility references: [Groq reasoning controls](https://console.groq.com/docs/reasoning), [strict structured outputs](https://console.groq.com/docs/structured-outputs).
