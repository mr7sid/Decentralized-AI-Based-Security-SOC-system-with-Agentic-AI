# Real PayNova application blocking and unblocking

Verified on 10 November 2026 (Asia/Karachi). This is an actual request gate in `D:\PayNova\app.py`, integrated with the existing SOC agent, human approval, PostgreSQL block state and `/blocks` dashboard. It is not a firewall adapter, a mock page or a second approval system.

## Architecture and authorization

PayNova installs `soc_integration.py` when `PAYNOVA_SOC_ENABLED=1`. Before serving application requests, it resolves the real socket peer and requests a signed, authenticated decision from GET `/api/agent/paynova/{asset_id}/decision?ip={peer}`. That narrowly scoped endpoint reads the existing asset/IP/expiry predicate in a read-only PostgreSQL transaction. PayNova has no SOC database credentials and exposes no blocklist mutation API. An unavailable or unauthenticated decision returns HTTP 503, rather than silently bypassing enforcement. A blocked peer receives HTTP 403 before login or other protected application handlers run. Existing response telemetry still records denied requests.

The `PayNovaAdapter` is separately allowlisted. It only accepts an explicitly authorized local-demo PayNova asset whose single dedicated target is `127.0.0.2/32`. Arbitrary external addresses, developer `127.0.0.1`, other loopback addresses, broad dedicated ranges, weak credentials and invalid ports are rejected. Existing evidence attribution, policy, incident-version checks, analyst approval, role/asset scope and CSRF checks remain mandatory. Other assets retain their existing simulation/application adapters.

PayNova sends server-generated event UUIDs, authenticated asset context and its actual observed source IP to the existing Auth/Web nodes. Nodes still perform their unchanged feature extraction, ML prediction, rules, signed detection forwarding and correlation. The controlled-demo marker is truthful: these are real HTTP observations of an authorized synthetic test client, not fabricated model results.

Only PayNova investigations receive additional verified response-scope context in the existing Groq request. It explains that REQUEST_BLOCK creates a pending approval; approval is not required merely to propose it. This fixes an observed semantic ambiguity where Groq recommended ALERT solely because a human approval was needed. Provider output is never coerced: ALERT/MONITOR remain valid and cannot create a block approval. Deterministic policy still evaluates the evidence independently.

## Verification, transactions and recovery

An actual HTTP probe cannot observe an uncommitted database change. PayNova therefore uses two durable phases without introducing a new table or migration:

1. Revalidate the approved proposal and commit scoped desired block state plus a `VERIFYING` execution receipt. This does not claim enforcement success.
2. Bind a real local TCP client to `127.0.0.2` and call PayNova's protected `/_soc/access-probe`. It uses exactly the same before-request gate as `/login` and every normal application route. A fresh nonce, asset, peer, decision and HMAC authenticate the result. Only a genuine signed HTTP 403 finalizes `EXECUTED`/`BLOCK_APPLIED` and its audit.

Unblock similarly commits material removal with `UNBLOCK_VERIFYING`, retaining the analyst, reason and request ID. Only a signed HTTP 200 finalizes UNBLOCKED/UNBLOCK_VERIFIED. Failed verification restores ACTIVE (or EXPIRED if its deadline passed), records failure and never marks successful removal. A failed apply check removes unverified desired state and records EXECUTION_FAILED. The controlled browser test also checks the ordinary `/login` route, not just the probe.

The existing worker recovers pending verification after a crash. Exact asset/IP advisory locks and receipt/material row locks serialize operations; finalizers use a nonblocking advisory lock so duplicate verifiers cannot exhaust the connection pool needed by PayNova's decision read. A busy operation can return HTTP 202 with a plainly pending state; dashboard polling shows its eventual outcome. Duplicates do not repeat completed enforcement. An old execution cannot affect a later block cycle. Persistent state is shared PostgreSQL data, not process memory, so PayNova and SOC restarts retain it.

During a brief pending interval the desired request-gate state may already be effective, but the dashboard does not claim it is verified. Database failure after that first commit leaves a recoverable pending operation, rather than an invented success. TTL remains the existing five minutes and is enforced on every read, even if the worker is unavailable. Audit is append-only for the runtime role. Administrator-level tamper resistance and remote/host firewall enforcement are outside this implementation.

## Source identity and management access

The demonstration really binds the client's TCP connection to `127.0.0.2`; it does not send an IP override. Developer `127.0.0.1` and unrelated `127.0.0.3` remain unaffected. Default trusted-proxy configuration is empty, so arbitrary X-Forwarded-For/Forwarded claims cannot change enforcement or telemetry identity. If an operator explicitly configures trusted proxy networks, parsing walks from the trusted socket side through a bounded chain, stopping at the first untrusted peer. Never configure an untrusted client network as a proxy.

The SOC decision endpoint requires the separate PayNova credential, exact local server peer and authorized asset configuration, and supports GET only. It cannot change block state. PayNova's existing `/dev/` record viewer now requires both socket peer `127.0.0.1` and `X-PayNova-Key`; authenticated local management remains available if SOC is down. The public access probe only reveals the caller's own signed access result and changes no enforcement state. SOC dashboard management remains on its separate service and authenticated analyst session.

This is a controlled single-machine demonstration. TCP source identity prevents HTTP-header spoofing; it is not cryptographic identity against another privileged local process that can bind the same loopback address. Multi-host/public deployment needs separately reviewed network/proxy identity and TLS configuration. No such deployment is claimed.

## Actual completed demonstration

Final report: `logs/paynova_integration_00d7752dadef43ceba6d02b7ace7e7ba/report.json`.

| Check | Observed result |
| --- | --- |
| Dedicated test client before attack | `/login` HTTP 200 |
| Real PayNova activity | Six failed login POSTs and six injection-pattern GETs; Auth and Web model-backed detections |
| Correlation | Stored critical incident from the two nodes |
| Reasoning | Real configured Groq provider; REQUEST_BLOCK; independent policy permitted proposal |
| Approval/execution | Actual React approval and explicit execution controls |
| Approved test client | Ordinary `/login` HTTP 403 and authenticated adapter HTTP 403 proof |
| Spoofed X-Forwarded-For | Still HTTP 403 |
| Developer and unrelated client | `127.0.0.1` and `127.0.0.3` still HTTP 200 |
| Dashboard | ACTIVE / BLOCK_APPLIED with incident, actor and reason |
| Full service restart | SOC, worker, nodes, frontend and PayNova restarted; block remained effective |
| Viewer attempt | Disabled Unblock control; actual POST denied HTTP 403 |
| Confirmed analyst Unblock | Required reason/confirmation; verified HTTP 200; UNBLOCKED |
| Duplicate removal | Existing outcome returned; exactly one UNBLOCK_VERIFIED audit |
| History | BLOCK_APPLIED, UNBLOCK_REQUESTED and UNBLOCK_VERIFIED retained |

This test used a new private schema in the approved clone `127.0.0.1:5432/fyp_soc_phase6c_20261025_173838_02034dc7` and a new SQLite file under its private log directory. It never opened original `fyp_soc` or PayNova's existing SQLite for test writes. The clone's existing 4,766 detections and 17 incidents, fingerprints and sequence values remained identical. Test services stopped and only the test-owned schema was removed. Existing user services were left untouched. No packet capture, external attack traffic or firewall changes occurred.

Earlier unsuccessful runs are retained in separate log directories. They found runner port selection/response-shape issues, real provider ALERT decisions, and a correctly rejected stale approval caused by the runner sending another test-client request after investigation. Those are not counted as successful demonstrations. No stale-approval safeguard or model result was bypassed to obtain the final pass.

## Automated reproduction

From PowerShell:

```powershell
Set-Location D:\Fyp
.\venv\Scripts\python.exe -B -u tests\run_paynova_integration.py --live-groq
.\venv\Scripts\python.exe -B -u tests\run_clone_regression.py
Set-Location D:\Fyp\frontend
npm test
npm run build
```

The first command starts isolated services and headless Chrome, performs real HTTP attack/approval/block/restart/unblock checks, writes a new report and stops its own services. It requires the already configured clone, runtime role, dependencies, Chrome and explicitly enabled Groq evidence transfer. It does not modify either `.env`. Groq availability/recommendations are not deterministic; a refused or failed investigation stops honestly without a fabricated approval. Runtime credentials are ephemeral and not printed. All supplied test IP traffic targets localhost only.

Existing browser fixture regressions can use an unused local port if the normal dashboard occupies 5173:

```powershell
Set-Location D:\Fyp\frontend
$fixtureListener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$fixtureListener.Start()
$env:SOC_FRONTEND_FIXTURE_PORT = [string]$fixtureListener.LocalEndpoint.Port
$fixtureListener.Stop()
npm run test:ui
Remove-Item Env:SOC_FRONTEND_FIXTURE_PORT
```

## Manual demonstration with the existing local profile

Configuration provisioning below is prepared but was **not applied** to your normal `.env` files during implementation. Existing services do not automatically gain PayNova enforcement permission. Use a configured analyst already authorized for investigation, approval and enforcement (or admin); the helper never elevates roles. Stop your normal SOC profile and PayNova before applying configuration.

Terminal 1, SOC configuration and services:

```powershell
Set-Location D:\Fyp
.\stop_full_soc.ps1
$paynovaAnalyst = Read-Host 'Existing authorized SOC analyst username'
.\venv\Scripts\python.exe -B integrations\paynova\configure.py --analyst $paynovaAnalyst
# Review the credential-free dry run, then explicitly provision the two local .env files:
.\venv\Scripts\python.exe -B integrations\paynova\configure.py --analyst $paynovaAnalyst --apply
.\start_full_soc.ps1 -ManualOnly
```

The manager guards the isolated clone and starts Flask, all three nodes, worker and React. The helper adds only PayNova asset settings/scope and server credentials; other assets/users/roles, database targets and Groq keys remain unchanged. It sets no PayNova SQLite override. No schema operation is performed. Do not substitute direct unguarded SOC startup against the original database.

Terminal 2, PayNova (the SOC interpreter already has the inspected dependencies):

```powershell
Set-Location D:\PayNova
& D:\Fyp\venv\Scripts\python.exe -B app.py
```

Terminal 3, bounded real client activity:

```powershell
Set-Location D:\Fyp
.\venv\Scripts\python.exe -B integrations\paynova\traffic.py attack
Start-Process 'http://127.0.0.1:5173'
```

Sign into Agentic AI Operations, investigate the latest PayNova incident for asset `paynova`, wait for Groq, and inspect its actual result. If it is an eligible REQUEST_BLOCK, use Human Approval Center to approve with a reason and explicitly apply the local application block. Do not send additional test-client traffic between investigation and approval/execution: new evidence legitimately invalidates an old proposal. ALERT/MONITOR or policy refusals must be reviewed, never converted into fake approvals.

After BLOCK_APPLIED appears, Terminal 3:

```powershell
.\venv\Scripts\python.exe -B integrations\paynova\traffic.py check
# Expected: real socket 127.0.0.2, /login HTTP 403.
.\venv\Scripts\python.exe -B integrations\paynova\traffic.py check --source 127.0.0.3
# Expected: unrelated client HTTP 200.
```

Open `/blocks`, select the PayNova record, Unblock, enter a reason and confirm. After UNBLOCKED appears:

```powershell
.\venv\Scripts\python.exe -B integrations\paynova\traffic.py check
# Expected: /login HTTP 200.
```

Complete manual removal within the existing five-minute TTL; EXPIRED is a separate outcome. Stop PayNova with Ctrl+C in Terminal 2; stop the managed SOC using `D:\Fyp\stop_full_soc.ps1` in Terminal 1. PostgreSQL and unrelated processes are not stopped by that command.

## Verification and file inventory

Build and frontend unit checks passed (26 unit tests). Existing browser regressions passed 66/66. Two additional real-PayNova dashboard tests passed with real Groq and no frontend interception; automated accessibility/overflow checks passed at 1440, 820, 390 and 320 pixels. Desktop BLOCK_APPLIED and mobile UNBLOCKED screenshots were visually inspected. Screenshots: `frontend/block-integration-results/paynova-block-applied.png` and `paynova-unblocked-{desktop,tablet,mobile,small-mobile}.png`. Mobile history scrolls within its table.

Final backend regression: **323 discovered; 314 passed, nine skipped, zero failures/errors**. Output is in `logs/paynova_regression.txt` and `logs/clone_regression_report.json`. Nine legacy tests requiring other service/backup configuration are explicitly skipped, not counted as passes. New PostgreSQL/unit regressions cover pending verification, failed apply/removal, restart recovery, nonblocking concurrent verifiers, service credentials/read-only methods, management authorization, fail-closed behavior, proxy parsing, protected targets and Groq proposal semantics.

Modified SOC agent files: `backend/agent/adapters.py`, `config.py`, `decisions.py`, `executor.py`, `block_lifecycle.py`, `block_management.py`, `block_routes.py`, `routes.py`, `worker.py`. New: `backend/agent/paynova.py`, `paynova_recovery.py`.

Modified frontend: `frontend/src/pages/BlockManagement.jsx`. New browser tests: `frontend/tests/integration/paynova-real.spec.js`, `paynova.playwright.config.js`. New backend tests/runner: `tests/test_paynova.py`, `tests/run_paynova_integration.py`.

New integration sources/helpers: `integrations/paynova/soc_integration.py`, `configure.py`, `traffic.py`. PayNova: modified `D:\PayNova\app.py` (install gate, canonical source, asset-authenticated telemetry, optional test SQLite target, debug off by default); new `D:\PayNova\soc_integration.py` (same source as the SOC integration copy). The original app is backed up in `logs/paynova_checkpoint_20261110_013021/paynova_app.py`.

Documentation: this file, linked from existing agent/block documentation and frontend README. No trained models, feature calculations, detection thresholds, correlation logic, original PostgreSQL records, startup scripts or schema were changed. All three ML SHA-256 hashes match the pre-task recorded values. No commit, push or merge was performed; unrelated existing changes were preserved on `repair/auth-phase2`.
