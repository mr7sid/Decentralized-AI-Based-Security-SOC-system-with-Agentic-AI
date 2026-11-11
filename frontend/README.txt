SOC DASHBOARD - FRONTEND FINAL REVIEW
====================================
Project: Decentralized AI SOC System with Agentic AI
Application: SOC Dashboard | Browser title: Decentralized AI SOC

Implemented pages
-----------------
/command-center       Real overview, trends, severity, incidents and node health
/incidents            Server-filtered, sorted, paginated incident register
/incidents/:id        Stored incident assessment and explicitly linked evidence
/investigation        Entry state directing the analyst to select an incident
/detections           Server-filtered, sorted, paginated detection register
/detections/:id       Stored node assessment, rule evidence and saved correlation
/nodes                Current health probes alongside stored event activity
/ai-operations        Authenticated, asset-scoped persisted agent investigations
/ai-operations/:id    Stored evidence, reasoning, policy and recorded audit
/approvals            Authenticated approvals, receipts, blocks and audit
/                     Redirect to /command-center
Unknown routes        Application not-found page

React/JSX, Vite, Tailwind CSS, React Router, Recharts and Lucide React.
The established Midnight SOC palette, Inter and JetBrains Mono are retained.
Fonts are bundled locally, with no runtime CDN dependency. Pages are lazy
loaded where appropriate. No mock security records ship in application code.

Installation and local development (Windows PowerShell)
------------------------------------------------------
Requires Node/npm, existing Python venv/backend dependencies, and PostgreSQL
for real API integration. Use installed Google Chrome for the browser suite.

  cd D:\Fyp\frontend
  npm.cmd ci
  npm.cmd run dev

Open http://127.0.0.1:5173 . Vite binds loopback and requires the chosen port.
This does not start Flask, detection nodes, collectors or a database.

  npm.cmd run build
  npm.cmd run preview

Static preview binds 127.0.0.1:4173. Preview does not supply the development API
proxy. For a future deployment, serve the SPA and approved API routes through
a reviewed authenticated host, with an index.html fallback for SPA deep links.

Starting an existing local Flask backend
---------------------------------------
First choose an approved NON-production development database with the current
schema. Provision it separately; application startup does not migrate schemas.
Set ALL DB_USER, DB_PASSWORD, DB_HOST, DB_PORT and DB_NAME in the backend process
environment before import/start. Existing environment variables take precedence
over dotenv. Do not leave DB_NAME inherited from the project's production .env.
Do not put any database credentials in VITE_* variables or browser code.

From D:\Fyp, after verifying that environment targets the approved dev database:

  .\venv\Scripts\python.exe -B -m flask --app backend.app run --host 127.0.0.1 --port 5000 --no-reload

The frontend development proxy forwards dashboard reads, /health, /ready and
authenticated /api/agent requests to fixed http://127.0.0.1:5000. It does not
proxy detection ingestion. Starting Flask does not start collectors or the
agent worker. Agent features are disabled by default and require explicit
test-database, analyst, asset and least-privilege runtime configuration.
The disposable runner below is the safest repeatable integration verification;
it sets every target explicitly and suppresses dotenv before app import.

Optional node services for real health probes (no collector startup):
  .\venv\Scripts\python.exe -B -m flask --app backend.nodes.auth.app run --host 127.0.0.1 --port 5002 --no-reload
  .\venv\Scripts\python.exe -B -m flask --app backend.nodes.network.app run --host 127.0.0.1 --port 5004 --no-reload
  .\venv\Scripts\python.exe -B -m flask --app backend.nodes.web.app run --host 127.0.0.1 --port 5003 --no-reload

Do not start live collectors or send test events to fyp_soc. This frontend review
did not connect to fyp_soc. Its future inspection requires separate permission.

Configuration and access boundary
---------------------------------
VITE_DASHBOARD_REFRESH_MS: optional Overview interval; allowed 0, 30000,
60000 (default), 300000. Nodes default to 60000 and offer manual/1/5 minutes.
Incident and detection registers default to manual refresh, with 1/5 minute
options. Scheduled reads run after completion, only while the page is visible.
Navigation/filter changes abort pending requests; stale values are hidden on
failure or offline transitions, and online recovery retries the current view.

The application shell reads /api/dashboard/nodes on entry and every 60 seconds
while visible, including the informational AI/approval routes. This shared
point-in-time health view is independent of each record page's time filters.
Desktop and mobile navigation share the same read lifecycle; failed/offline
reads clear previous node statuses. The sidebar refresh button retries safely.
Operations navigation sits directly below the application name; the sidebar
environment block has been removed. Database verification remains in Help.
Workspace information (the Help button) explicitly verifies /health and /ready,
shows separate database/schema results and the check timestamp, and explains
UTC dates, stored evidence and unavailable agent/approval capabilities.
Database connectivity is labelled as the last explicit check, not continuous
monitoring; an offline transition clears the previous verification.

Backend-only settings (see ../docs/dashboard_api.txt):
  DASHBOARD_FRONTEND_ORIGINS: explicit exact loopback frontend origins when
    an Origin header is present, e.g. http://127.0.0.1:5173 . No wildcard CORS.
  DASHBOARD_PROBE_TIMEOUT: bounded connect/read timeout, default 0.5 seconds.
  DASHBOARD_AUTHENTICATION_NODE_HEALTH_URL: default http://127.0.0.1:5002/health
  DASHBOARD_NETWORK_NODE_HEALTH_URL: default http://127.0.0.1:5004/health
  DASHBOARD_WEB_NODE_HEALTH_URL: default http://127.0.0.1:5003/health
Probe addresses are configured only on the backend; the browser cannot override
them. Do not make the Vite proxy destination client-controlled.

NO dashboard authentication/authorization is implemented. Keep Vite and Flask
local. Do not share publicly or through a tunnel. Shared deployment requires
authenticated sessions/tokens, read permissions, HTTPS, and trusted proxy
configuration. CORS is not authentication.

Integrated APIs and truthful field mapping
-----------------------------------------
All API methods in src/services/api.js are GET-only, encoded, cancellable, use
no-store and omit credentials. Timeout is 5 seconds. No direct PostgreSQL access.

GET /api/dashboard/overview
  Stored detection counts: total, prediction_1, prediction_0,
  with_triggered_rules, distinct_source_ips. Stored incident counts: total,
  unresolved, by_status and by_severity.
GET /api/dashboard/analytics/trends
  UTC buckets: bucket_start, detections.total/by_node, incidents_created,
  incidents_by_current_severity. No simulated traffic or live packet rate.
GET /api/dashboard/analytics/severity
  Current incident severity grouped by incident creation time, not severity
  history. Unknown legacy labels remain supported.
GET /api/dashboard/incidents
  id,source_ip,alert_name,severity,correlation_risk_score,status,verdict,
  nodes_involved,attack_types,multi_stage_attack,event_time,alert_time,last_updated.
  Filters q,source_ip,severity,status,verdict,node,from,to; sort alert_time,
  last_updated,correlation_risk_score; order asc/desc; page/page_size.
GET /api/dashboard/incidents/{id}
  Full stored incident, description/rules/detection_ids, referenced/available/
  missing evidence counts. history.available=false; no invented timeline.
GET /api/dashboard/incidents/{id}/detections
  Only explicitly referenced detections. page/page_size,node,prediction,from,to.
GET /api/dashboard/detections
  id,event_id,node,source_ip,prediction,attack_type,ml_confidence,risk_score,
  triggered_rules,timestamp. Nullable legacy event IDs remain supported.
  Filters q,source_ip,node,prediction,attack_type,event_id,risk_min,risk_max,
  from,to; sorts timestamp,risk_score,id with asc/desc; page/page_size.
  No per-detection severity or associated incident ID is returned. The interface
  does not invent them. Risk is separate from raw ML confidence. A prediction
  may include node rules, and a detection is not necessarily an attack.
GET /api/dashboard/detections/{id}
  detection and correlation_at_ingestion (nullable saved object). Allowlisted
  structured snapshot fields only; no generic private payload rendering or
  incident relationship inferred from an unexpected JSON key.
GET /api/dashboard/nodes
  from,to only. Three node identifiers, health.status/checked_at/http_status,
  stored_activity.detection_count/latest_event_timestamp, telemetry_available.
  healthy,unreachable,invalid_response,not_configured are shown explicitly.
  Counts/latest events are bounded by the chosen window. Zero activity does
  not imply downtime. A recent event does not establish service availability.
  No CPU, memory, latency, throughput, performance or collector data exists.
GET /health and GET /ready
  Client supports separate database-connectivity and schema-readiness checks;
  isolated integration verifies them. Topbar Overview connectivity means
  API availability. Elsewhere the topbar says Read-only console until an explicit
  Help-panel check. Backend verified means both connectivity/readiness checks
  succeeded; each record page separately reports its own read status.

Lists use data.items and meta.pagination (page,page_size,total_items,total_pages).
Queries are server-side; the client does not filter only the loaded page while
claiming database-wide coverage. Page sizes 10/25/50/100; API maximum 100.
Record lists default to 24h, support all time and custom UTC boundaries.
Node activity supports 1h/24h/7d/30d; all probes remain point-in-time.
Timestamps are clearly UTC, intervals [from,to), and zero differs from missing.
Each API response uses its own database snapshot; page panels are not one
cross-request transaction. Missing/invalid IDs and API errors remain explicit.

Agent investigations and human approvals
---------------------------------------
See ../docs/agent_system.md for configuration, migration/rollback, role and
asset scopes, exact startup commands, endpoints, testing and limitations.
The separate agent client uses server-signed sessions and CSRF tokens, never
browser-stored passwords or database/Groq credentials. Unconfigured backends
remain unavailable, with no fabricated activity. All existing dashboard reads
remain read-only. Agent mutations require explicit authenticated authorization.
Approval and execution are separate requests. A SIMULATED receipt never means
an enforced block. Automatic investigation is disabled by default; automatic
approval and automatic execution do not exist. No external firewall adapter
is enabled. Source evidence attribution must be explicitly attested per asset.

The new isolated end-to-end runner is tests/run_agent_e2e.py from the repository
root (optional agent dependencies required). It starts its own temporary DB,
Flask and Vite processes, mocks Groq, exercises a simulation and stops them.
It does not use the original fyp_soc database or start live detection collectors.

Verification commands
---------------------
From frontend:
  npm.cmd test
  npm.cmd run build
  npm.cmd run test:ui

The fixture suite starts/stops its own Vite process and never reuses a server.
If a personal dev server occupies 5173, select an unused local test port:
  $env:SOC_FRONTEND_FIXTURE_PORT = '5183'
  npm.cmd run test:ui
  Remove-Item Env:SOC_FRONTEND_FIXTURE_PORT

Chrome is required; install dependencies/browser separately if unavailable.
Fixture data lives only in tests/browser and is intercepted, never used as an
application fallback. Tests cover loading, empty, populated, partial failure,
offline recovery, cancellation, filters, sort, pagination, detail navigation,
dialog focus, console errors, all routes, reduced layouts and automated axe
WCAG A/AA checks at 1440/820/390/320 pixels.

Real API integration, from D:\Fyp:
  .\venv\Scripts\python.exe -B -u frontend/tests/run_integration.py
Optional PostgreSQL binary location (if not on PATH):
  $env:SOC_TEST_POSTGRES_BIN = 'C:\Program Files\PostgreSQL\17\bin'

This runner creates a fresh temporary cluster on a non-production port, seeds
33 synthetic detections/2 incidents ONLY there, starts guarded central/auth/
network/web HTTP services, verifies their configuration, starts an isolated
Vite proxy and runs five real browser/API scenarios WITHOUT interception.
It compares record SHA-256 fingerprints and sequence values before/after reads.
No node ingestion, packet capture or enforcement occurs. Only the runner's own
services/cluster are stopped; test output is under ../logs/frontend_integration_*
and integration-results/. Both are ignored by Git. Production is never queried.
Cleanup deletes only its own TemporaryDirectory after cluster shutdown.

Visual refinement (29 October 2026)
----------------------------------
src/styles/refinement.css supplies shared navigation, card, table, chart,
filter, detail, empty/error and responsive styling over the existing layouts.
src/styles/tokens.css retains the navy/slate and cyan semantic token system.
No extra dependencies or new application were introduced. The terminal icon
and decorative sidebar architecture slogan were removed. Chart tooltips now
include series keys alongside their actual stored values. New shell browser
tests cover API-backed statuses, verification failures, offline recovery,
mobile navigation, Help functionality and automated dialog accessibility.
The shared modal keeps Escape and Tab working when a pending action becomes
disabled and browser focus moves to the document body. This visual pass uses
intercepted synthetic browser fixtures only; it does not connect to PostgreSQL.
Its command output is saved under ../logs/redesign_{unit,build,browser}.txt.
FINAL_REVIEW.txt records the preceding functional implementation/integration
stage; it is not a new live-database verification for the visual redesign.

Optional full backend suite, also isolated:
  .\venv\Scripts\python.exe -B -u tests/run_postgres_tests.py

Final recorded results and file inventory are in FINAL_REVIEW.txt. Screenshot
fixtures test layout/state coverage; real-service integration independently
verifies field mappings against actual PostgreSQL rows. Automated accessibility
checks do not replace manual screen-reader usability testing.

Backend integration update (9 November 2026)
------------------------------------------
Use ../docs/backend_demo_verification.md for the guarded one-command startup,
standalone event generator, current scoring policy and actual verification.
The frontend was not redesigned. Same-query refreshes now keep successful
content mounted until the next response; failures/offline/key changes still
clear obsolete data. Overview defaults to 10 seconds, agent views to
5 seconds, and Node Monitoring to 10 seconds. Existing list manual-refresh
defaults are retained, with optional 5/10-second intervals. The Vite proxy host
remains 127.0.0.1; only its validated port can vary for isolated managed tests.

IP Block Management (9 November 2026)
------------------------------------
The authenticated /blocks register and per-execution history integrate existing
approvals, simulated enforcement, confirmed unblocking and permanent audit.
See ../docs/block_management.md for contracts, permissions, lifecycle semantics,
actual-dashboard test results, screenshots and the task file inventory.

Real local PayNova enforcement (10 November 2026)
-----------------------------------------------
../docs/paynova_enforcement.md documents the PayNova adapter, authenticated
request gate, real-Groq dashboard demonstration, scoped TCP test identity,
HTTP verification/restart recovery, tests and manual/automated commands.
Normal .env provisioning is explicit; the integration test uses its own
private clone schema and never alters the original fyp_soc database.

SOC Dashboard frontend redesign (10 November 2026)
------------------------------------------------
Display identity: SOC Dashboard / AI-Powered Security Monitoring. The project,
service identifiers, API routes and asset identities remain unchanged.
See ../docs/sentinel_frontend_redesign.md for page design, exact file inventory,
PKT conversion, real read-only verification, screenshots and test results.

Event times display in Asia/Karachi (PKT, UTC+05:00). Custom date inputs use
PKT; URL/API boundaries remain UTC instants. Record links preserve the selected
dashboard interval. Incident history, asset linkage and node model/collector
telemetry are never invented where APIs do not return them.

The header and agent workflows share one analyst session. Operational queue
counts use existing authenticated APIs; unavailable counts remain unavailable.
Approving a request remains separate from execution; all reason, confirmation,
CSRF and backend scope/policy checks are retained.

Generated Playwright reports, traces and screenshots are excluded from Vite's
file watcher. Tailwind scans application source only. Test artifact generation
therefore cannot reload an open dashboard or disrupt browser assertions.
The existing managed startup and npm commands remain supported.


Final visual redesign verification
----------------------------------
The Overview uses an integrated header, metric ledger, incident/attention
workbench and step-area bucket chart. Incident case context, recorded workflow
stages and block authorization have dedicated layouts. Mobile tables become
labelled record cards while retaining sortable controls and server pagination.
The application remains connected to existing APIs; no fallback statistics exist.
Before/after screenshots and an HTML comparison are generated under:
  block-integration-results/final-redesign/
Full implementation and verification: ../docs/final_dashboard_redesign.txt
