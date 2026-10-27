SOC DASHBOARD - PHASE 8 STEP 5
================================

Scope
-----
React/JSX, Vite, Tailwind CSS, React Router, Recharts and Lucide React.
The Command Center, incident workspaces and Detection Explorer use the existing
read-only APIs. Node Monitoring remains a foundation shell. No sample detections, incidents, AI
decisions or approvals ship in application code. Visual test fixtures live only
under tests/browser and are intercepted in the browser, never sent to Flask.

Start locally (Windows PowerShell)
---------------------------------
  cd D:\Fyp\frontend
  npm.cmd ci
  npm.cmd run dev
Open http://127.0.0.1:5173 . Vite binds loopback only and uses a strict port.
No Flask service, database, node or collector is started by these commands.

  npm.cmd run build
  npm.cmd run preview
Preview is also loopback-only, at port 4173. It previews static build output;
the development API proxy is NOT provided by preview or a static file host.

Backend communication and safety
--------------------------------
src/services/api.js maps all nine approved Flask dashboard capabilities:
  overview, incidents, incident details, linked detections, detection history,
  detection details, nodes, severity distribution and activity trends.
It exposes GET methods only, validates record IDs, encodes queries, omits
credentials, supports cancellation, applies request timeouts and converts JSON
or network failures into safe UI errors. Components never access PostgreSQL.

The development proxy forwards only /api/dashboard, /health and /ready to the
fixed loopback target http://127.0.0.1:5000 . It does not proxy ingestion.
Configure the backend's explicit DASHBOARD_FRONTEND_ORIGINS allowlist for the
local frontend origin when needed (see docs/dashboard_api.txt). Never enable
wildcard CORS. Do not put DB credentials or secrets into Vite variables.

Entering the Command Center fetches overview, trends, severity, recent incidents
and nodes. Incident pages fetch stored incidents and linked evidence. Detection
pages fetch stored detection records and optional saved correlation context. Other
page shells send no record requests. The topbar reports the
Command Center's API availability, not independent database/schema health.
Node availability comes from the nodes API's point-in-time health probes.
Use an isolated backend/test database for further integration verification.
This phase did not start or connect to the existing PostgreSQL database.

Local-only boundary
-------------------
No user authentication or authorization is implemented. Do not expose Vite,
the preview server, or Flask publicly, through a tunnel or shared proxy.
Before shared deployment, add authentication, read permissions, HTTPS and a
reviewed trusted-proxy/session configuration. CORS is not authentication.
No firewall changes, blocking, autonomous actions or LangGraph are implemented.

Routes
------
/ redirects to /command-center
/command-center      SOC Command Center (connected)
/incidents           Incident Management (connected)
/investigation       Incident Investigation entry (select a record)
/incidents/:id       Incident Investigation (connected)
/detections          Detection Explorer (connected)
/detections/:id      Detection Details (connected)
/nodes               Node Monitoring
/ai-operations       Agentic AI Operations - explicitly not implemented
/approvals           Human Approval Center - explicitly not implemented
Unknown paths have an application-level not-found view. A future production
host must serve index.html as the SPA fallback for legitimate route deep links.

Design system and code layout
-----------------------------
src/styles/tokens.css   Requested palette, semantic severity, fonts, radii and
                       shadows. Tailwind theme names map to the same variables.
src/styles/app.css      Responsive layout/component styling and motion rules.
src/components/ui.jsx  Buttons, badges, risk, inputs, cards, accessible dialogs,
                       sticky tables, pagination, loading/error/empty states.
src/components/ChartFrame.jsx
                       Recharts container, tooltip and chart theme, rendering
                       only API series in the Command Center.
src/layouts/           Collapsible sidebar, mobile drawer, breadcrumbs, footer.
src/pages/             Page shells and reserved future-capability views.
src/hooks/             Explicit connection-check lifecycle/cancellation.
src/services/          Centralized read-only HTTP client.

Inter and JetBrains Mono are bundled from Fontsource. No CDN/font request is
made at runtime. Technical identifiers use the monospace token. Severity uses
LOW=success, MEDIUM=warning, HIGH=orange, CRITICAL=rose, consistent with the
existing incident score bands (no scoring logic is changed).
Reduced-motion preferences disable animations. Dialogs trap focus, close with
Escape and restore focus; background content is inert while a dialog is open.
Use [ outside form fields to collapse/expand desktop navigation.

Verification
------------
  npm.cmd test         API client + dashboard service unit tests (Node runner).
  npm.cmd run test:ui  Headless Chrome/Playwright + axe accessibility tests.
The browser suite uses installed Google Chrome (channel: chrome). It starts
and stops only its Vite test server. If Chrome is absent, install an appropriate
browser or change the local test channel; it does not download one silently.
Test-only route intercepts simulate dashboard responses, including failures.
They do not enter application code, and do not use fyp_soc or any live services.
Tests cover every navigation section at 1440, 820, 390 and 320 CSS-pixel widths,
document overflow, active navigation, deep links, mobile menu, focus behavior,
filters, unavailable counts, explicit requests and WCAG A/AA automated checks.
Screenshots are saved to test-results/screenshots (ignored by Git).
Playwright HTML reports and traces are ignored by Git too.

Limitations
-----------
Outside the Command Center, filtering controls retain/reset local view settings
but do not yet filter records. Unavailable counts show a dash, never a fabricated
zero. Pagination is inactive until an actual record total is supplied.
Command Center loading/error states are exercised through API requests.
Automated accessibility checks are not a full screen-reader/manual audit.
The Command Center consumes API chart data; incident actions, exports and global
search remain unavailable. The build is not a production deployment configuration.

Historical Step 2 verification results
---------------------------
Production build: PASS (final build after accessibility corrections).
API client unit tests: 6 passed, 0 failed.
Playwright browser tests: 8 passed, 0 failed.
All seven sections were checked at 1440, 820, 390 and 320 pixels: no horizontal
document overflow, no automated axe WCAG A/AA violations. Twenty-one page
screenshots were captured at desktop/tablet/mobile sizes. Eight screenshots
were visually inspected, covering all seven section designs across those sizes:
  desktop-command-center, mobile-command-center, desktop-incidents,
  tablet-nodes, mobile-ai-operations, desktop-investigation,
  tablet-detections, mobile-approvals.
This is Chrome headless verification, not cross-browser, real-device or
screen-reader certification. Inert background and dialog trigger-focus return
were corrected after the first test run; final browser results pass.
No live backend/database integration was performed in this foundation phase.
Vite test server was stopped; ports 5173 and 4173 were confirmed not listening.
All three saved ML artifact hashes match the previously recorded values.

Complete Step 2 source inventory (20 new files)
----------------------------------------------
frontend/.gitignore
frontend/README.txt
frontend/index.html
frontend/package.json
frontend/package-lock.json
frontend/vite.config.js
frontend/playwright.config.js
frontend/public/favicon.svg
frontend/src/main.jsx
frontend/src/App.jsx
frontend/src/styles/tokens.css
frontend/src/styles/app.css
frontend/src/layouts/AppLayout.jsx
frontend/src/pages/pages.jsx
frontend/src/hooks/useConnection.jsx
frontend/src/services/api.js
frontend/src/components/ui.jsx
frontend/src/components/ChartFrame.jsx
frontend/tests/api.test.js
frontend/tests/browser/foundation.spec.js
node_modules, build output, test reports, screenshots and traces are ignored.
Backend/database files were not modified by Step 2. Step 1 was committed
separately as 6a382be on repair/auth-phase2, with exactly its four approved files.

Step 3 Command Center behavior
-----------------------------
All five queries share one exact from/to range per cycle. Default: last 24 hours;
other choices: 1 hour, 7 days, 30 days. Trends use hourly buckets for short ranges
and daily buckets for 7/30 days. KPIs, incidents, severity and stored node activity
use those boundaries; node health is a current point-in-time probe regardless
of the selected historical range. Each endpoint has its own database snapshot.

Refresh: default 60000ms AFTER the previous cycle completes, not an overlapping
setInterval. Configure VITE_DASHBOARD_REFRESH_MS before starting/building Vite;
supported values: 0, 30000, 60000, 300000. The UI offers the same choices.
Changing range/refresh settings cancels the previous cycle and reloads. A manual
refresh cannot run while requests are pending. Timers and requests are cleaned
up on navigation/unmount. Hidden tabs skip polling; visibility/online recovery
rechecks. Browser offline clears displayed values and disables manual refresh.
Cancelled and late responses cannot replace current results.

During a refresh, skeletons replace the previous results. Failed panels show an
error rather than old values or fabricated zeroes. Other successful panels stay
available with a partial-results warning. A completed-check timestamp is not
the time an event occurred. KPI counts are not estimates or simulated activity.

Overview metrics come directly from stored totals. Unresolved incident counts
are for incidents CREATED IN THE SELECTED RANGE, using their current status;
they are not an all-time unresolved total. Positive ML predictions are separate
from rule evidence and do not mean confirmed attacks. Severity distributions
show current stored severity, not severity changes reconstructed over time.
Recent incidents are the latest five by alert_time; links open the existing
investigation shell. Resource/collector telemetry is not invented.

Added files:
  src/pages/CommandCenter.jsx
  src/hooks/useCommandCenter.js
  src/services/commandCenter.js
  src/styles/command-center.css
  tests/commandCenter.test.js
  tests/browser/command-center.spec.js
  tests/browser/command-fixtures.js
Modified files:
  README.txt, package.json, src/App.jsx, src/components/ChartFrame.jsx,
  src/hooks/useConnection.jsx, src/layouts/AppLayout.jsx, src/pages/pages.jsx,
  tests/browser/foundation.spec.js
Old Command Center placeholder code was removed. Other page functionality was
not expanded. Command Center code/charts are lazy-loaded in a separate bundle.

Verification boundary: browser HTTP interception supplies representative
synthetic records ONLY inside Playwright. Screenshots under test-results show
these test records, not production activity. This step did not start Flask or
PostgreSQL, connect to fyp_soc, or verify against actual backend database rows.
The production application uses the real approved GET API contracts with no
fixture fallback. Backend endpoint/database verification remains covered by
the previously accepted Step 1 tests; it was not rerun as live integration here.

Historical Step 3 verification results
-------------------------------
Production build: PASS, without the earlier oversized-chunk warning after
route-level lazy loading (application ~300KB, Command Center ~390KB minified).
Unit tests: 9 passed, 0 failed (all 6 existing API tests plus 3 service tests).
Browser tests: 20 passed, 0 failed (12 Command Center plus 8 foundation tests).
Populated, empty, pending, error, disconnected/offline and recovery states,
exact shared ranges, automatic refresh/pause, navigation cleanup and cancellation
of late range responses are covered. Automated axe A/AA and document-overflow
checks pass at 1440, 820, 390 and 320 CSS pixels. All four populated Command
Center screenshots were visually inspected; these contain TEST FIXTURES ONLY:
  test-results/screenshots/command-center-desktop-populated.png
  test-results/screenshots/command-center-tablet-populated.png
  test-results/screenshots/command-center-mobile-populated.png
  test-results/screenshots/command-center-small-mobile-populated.png
Tables intentionally scroll within their own container on narrow screens;
the full page does not scroll horizontally. No screen-reader or real-device
certification is claimed. The Vite test server is stopped; ports 5173 and 4173
are no longer listening. All three model artifact hashes are unchanged.
No backend files or PostgreSQL records were modified. Step 2's 20 files were
committed separately as 46471f8. Step 3 changes are left uncommitted for review.

Step 4 - Incident management and investigation
----------------------------------------------
The approved Step 3 Command Center and naming changes were committed as
e53b349 on repair/auth-phase2 (18 frontend files). Step 4 stays uncommitted.

Integrated GET endpoints:
  /api/dashboard/incidents
  /api/dashboard/incidents/{id}
  /api/dashboard/incidents/{id}/detections
No mutation or action endpoints are called. No backend contracts are changed.

Incident list:
  Real records, stored severity/status/verdict, source IP, contributing nodes,
  correlation score, creation and update times. Whole-row pointer navigation
  and ordinary keyboard-accessible links open the investigation page.
  Filters are applied explicitly: q (alert name/IP), severity, status, node,
  exact source IP and exact verdict. No unsupported fields are forwarded.
  Created time, updated time and correlation score can be sorted on the server.
  Server pagination supports 10/25/50/100 records per page and resets to page 1
  on applied filter, sort or page-size changes. Reset also clears unapplied
  local drafts. Counts are API pagination totals, not global SOC statistics.
  Date presets reuse Command Center UTC range calculations, plus all-time or
  custom UTC boundaries. Incident dates select alert_time (creation time).
  Applied view settings live in the URL and are retained when returning from
  an investigation opened from the list.

Investigation:
  Full stored incident assessment, current severity/status/score/verdict, source
  IP, node membership, attack types, triggered rules and multi-stage flag.
  Recorded event_time, alert_time and last_updated are separate defined fields,
  not an inferred timeline. Incident change history is explicitly unavailable.
  Related evidence is obtained only from the incident's stored detection IDs.
  Referenced, available and missing counts come from the API. Missing references
  are reported without changing records or creating replacement evidence.
  Evidence has server pagination, node/prediction filters and date filtering
  by detection timestamp. Its default is ALL linked event times, independent
  of the incident-list time range. Backend ordering is newest detection first.
  Native expandable details show node, attack type, IP, event time, UUID,
  raw prediction, raw stored confidence/risk and triggered rules. Legacy NULL
  UUIDs are labeled "Not supplied (legacy record)". No usernames or other raw
  collector fields absent from the DTO are invented.
  A missing ID opens an entry view; invalid IDs cause no network requests;
  nonexistent IDs show a not-found view and do not request linked evidence.
  No investigation notes, AI decisions, approvals or response actions exist.

Read lifecycle:
  useReadOnlyResource centralizes cancellation and state handling for the new
  pages. Manual refresh is the default. The list optionally refreshes at one-
  or five-minute intervals AFTER each cycle completes. Requests and timers are
  cancelled on view/filter changes and unmount. Hidden/offline states suspend
  reads; visibility/online recovery retries. Failures/offline/key changes clear
  previous data rather than presenting it as current. Detail and evidence
  errors remain separate. Refresh incident reloads its assessment and evidence;
  Refresh evidence reloads only the current evidence page.
  No frontend dependencies were added. Shared table extensions are optional;
  Command Center behavior, design tokens and styles are preserved.

Step 4 changed-file inventory (paths relative to frontend)
---------------------------------------------------------
Created:
  src/components/IncidentControls.jsx
  src/hooks/useReadOnlyResource.js
  src/pages/IncidentManagement.jsx
  src/pages/IncidentInvestigation.jsx
  src/services/incidents.js
  src/styles/incidents.css
  tests/incidents.test.js
  tests/browser/incident-fixtures.js
  tests/browser/incidents.spec.js
Modified:
  README.txt
  src/App.jsx
  src/components/ui.jsx
  src/layouts/AppLayout.jsx
  src/pages/pages.jsx
  tests/browser/foundation.spec.js

Verification boundary:
  Application pages consume actual API responses; there is no fixture fallback.
  Playwright intercepts provide synthetic records ONLY in tests. They never
  write those records to PostgreSQL or call the Flask backend. No fyp_soc
  connection or live backend/database integration was performed in Step 4.
  Browser checks use installed headless Chrome; real devices, other browser
  engines and manual screen-reader certification are outside this verification.
  On narrow screens the table scrolls locally; the document does not overflow.
  Authentication is still required before any public/shared deployment.

Historical Step 4 final verification
-------------------------
Production build: PASS. Unit tests: 14 passed, 0 failed. Full frontend browser
suite: 32 passed, 0 failed (12 Command Center, 8 foundation, 12 incident tests).
Coverage includes server-side search/filter/sort/pagination, stored evidence,
legacy NULL UUID, missing and invalid IDs, loading/empty/error/offline/recovery,
separate detail/evidence failures, cancelling reads on navigation, and stopping
automatic refresh when leaving the incident page. All four widths pass document
overflow, pagination containment and automated axe WCAG A/AA checks.

Eight incident screenshots were generated (synthetic test data only):
  test-results/screenshots/incidents-management-desktop.png
  test-results/screenshots/incidents-management-tablet.png
  test-results/screenshots/incidents-management-mobile.png
  test-results/screenshots/incidents-management-small-mobile.png
  test-results/screenshots/incidents-investigation-desktop.png
  test-results/screenshots/incidents-investigation-tablet.png
  test-results/screenshots/incidents-investigation-mobile.png
  test-results/screenshots/incidents-investigation-small-mobile.png
Desktop and mobile screenshots of both pages were visually inspected. Timestamp
definition-list semantics, unapplied-filter reset behavior and mobile pagination
clipping were corrected before final verification. Investigation snapshots are
captured from the top of the page after expanding the first evidence record.

The existing port-5173 development server was not stopped or repurposed. Browser
tests used the ignored temporary logs/frontend-naming.config.mjs on port 5183;
the temporary server was stopped after verification. No Flask/PostgreSQL service
or collector was started. All model hashes match their previously recorded
values, and backend code, schema, stored records and detection policies remain
unchanged. Step 4 files are uncommitted, awaiting approval before Step 5.

Step 5 - Detection Explorer and details
---------------------------------------
Approved Step 4 changes were committed as 4028c3a on repair/auth-phase2 (15
frontend files). Step 5 stays uncommitted. Node Monitoring is not implemented.

Inspected backend/dashboard.py, database/models.py, the correlation snapshot
structure, and docs/dashboard_api.txt before choosing fields and controls.
Integrated GET /api/dashboard/detections and GET /api/dashboard/detections/{id}.
The application uses the real API client; it has no generated-record fallback.

Exact detection fields consumed:
  id, event_id, node, source_ip, prediction, attack_type, ml_confidence,
  risk_score, triggered_rules, timestamp.
  Pagination uses meta.pagination.page/page_size/total_items; API metadata can
  also supply generated_at. Read-status check time is a frontend request time,
  never substituted for the stored event timestamp.

Exact API filters/controls:
  q (literal source-IP/attack-type search), node, prediction (0 or 1),
  source_ip (exact), attack_type (exact), event_id (exact UUID), risk_min,
  risk_max, from, to, sort, order, page, page_size.
  Sorting is restricted to id, timestamp and risk_score; order is asc/desc.
  Page sizes: 10,25,50,100. The date presets reuse the Command Center range
  calculation, plus all-time or custom UTC boundaries. All date filters use
  detection timestamp, not incident creation time. Filtering/search/sorting
  occur on the backend over the stored database, not over just the loaded page.
  Severity filtering is NOT supported by this API and is not offered.

List and detail presentation:
  Detection IDs use DET-<id> display labels, without changing the stored ID.
  Source nodes use the existing Authentication/Network/Web visual labels.
  Stored attack_type labels are displayed literally; every observation is not
  assumed to be an attack. Prediction and risk may include existing node rule
  decisions, so the detail card is labeled Stored node assessment, not pure ML.
  Model confidence remains its own raw value and is not inferred from risk.
  Zero prediction/risk/confidence and empty rule arrays remain meaningful zero
  values; unavailable values are labeled distinctly. No detection severity is
  derived from a score or from words inside attack_type.
  Event metadata is separated from node assessment fields and detection rules.
  NULL/missing event UUID is labeled as not supplied (legacy-compatible record).
  Original/raw request payloads, credentials, headers, usernames and trained
  feature values are not provided by the DTO and are not invented or displayed.

Optional correlation_at_ingestion:
  Rendered as structured historical context, never as current incident state.
  Documented fields displayed when present: severity, correlation_risk_score,
  event_count, node_count, active_window_minutes, history_window_minutes,
  correlated, multi_stage_attack, reasons, attack_types, triggered_rules,
  nodes_involved, detection_ids and node_summaries.
  Per-node summaries use event_count, strongest_risk_score,
  strongest_detection_id and rules. Explicit detection references can navigate
  to the corresponding detection details. Large arrays are bounded in the UI
  with explicit additional-item counts (50 tokens/references, 30 reasons/node
  names, 20 node summaries). Arbitrary nested keys and private metadata are
  excluded, rather than dumped as JSON. An absent snapshot remains unavailable;
  no correlation call or reconstructed analysis is performed.
  The API exposes NO associated incident ID, so no incident relationship or
  link is inferred from an IP, timestamp, score, or unexpected extra JSON key.

Engineering and safety:
  Reuses the API client, cancellable read-only resource hook, table, pagination,
  risk display, node labels, badges, timestamp formatter and UTC range controls.
  Shared recordWindowQuery and RecordTime were extracted without changing the
  incident query contract or presentation. No dependencies were added.
  Manual refresh is the default; optional 1/5-minute refresh uses completion-
  based timers with cleanup. Filter changes and navigation cancel old reads.
  Offline/errors replace old values; online recovery retries. URL view settings
  and applied filters survive navigation back from a detection detail.
  Command Center, incident workflows, backend API contracts and node behavior
  are unchanged. No backend/database/ML/enforcement work is part of Step 5.

Step 5 changed files (paths relative to frontend)
-------------------------------------------------
Created:
  src/pages/DetectionExplorer.jsx
  src/pages/DetectionDetails.jsx
  src/services/detections.js
  src/styles/detections.css
  tests/detections.test.js
  tests/browser/detection-fixtures.js
  tests/browser/detections.spec.js
Modified:
  README.txt
  src/App.jsx
  src/components/IncidentControls.jsx
  src/layouts/AppLayout.jsx
  src/pages/IncidentManagement.jsx
  src/pages/pages.jsx
  src/services/incidents.js
  tests/browser/foundation.spec.js
  tests/browser/incidents.spec.js

Verification boundary:
  All populated screenshots and browser responses use synthetic test fixtures
  under tests/browser ONLY. No fixture records are sent to Flask or written to
  PostgreSQL. Step 5 does not start or connect to fyp_soc or another live backend.
  Live backend/database record verification is not claimed. The existing local
  development server stays on port 5173; browser tests use temporary port 5183.
  Headless Chrome and automated axe checks do not replace real-device or manual
  screen-reader validation. Tables intentionally scroll inside their container
  at narrow widths. Authentication is still required for shared deployment.

Step 5 final verification
-------------------------
Production build: PASS. Unit suite: 20 passed, 0 failed (14 existing plus 6 new
detection tests). Full browser suite: 44 passed, 0 failed (all 32 prior tests plus
12 detection tests). Command Center and Incident Management regressions pass.
The seven-page foundation accessibility test has a 60-second test budget to
accommodate all seven scans and screenshots; no assertion was removed.

Coverage includes actual query-field mapping, server pagination/sorting/search,
risk/prediction zero filters, UTC ranges, raw zero confidence/risk/prediction,
legacy UUID absence, optional historical snapshots, private-key exclusion,
absence of inferred incident relationships, error/empty/loading/offline/recovery,
cancelled filter requests, late-response rejection and automatic refresh cleanup.
Automated axe WCAG A/AA and document-overflow checks pass at all four requested
widths. The node-assessment labels were corrected after inspecting how existing
node rules can affect the persisted prediction/risk, without modifying nodes.

Generated screenshots (all contain SYNTHETIC TEST FIXTURES ONLY):
  test-results/screenshots/detections-explorer-desktop.png
  test-results/screenshots/detections-explorer-tablet.png
  test-results/screenshots/detections-explorer-mobile.png
  test-results/screenshots/detections-explorer-small-mobile.png
  test-results/screenshots/detections-details-desktop.png
  test-results/screenshots/detections-details-tablet.png
  test-results/screenshots/detections-details-mobile.png
  test-results/screenshots/detections-details-small-mobile.png
Desktop and mobile screenshots of both pages were visually inspected. This is
not actual PostgreSQL-record or live-backend integration verification.

The temporary test server is stopped after verification; the existing port-5173
development server remains untouched. All three saved ML artifact hashes match
the recorded values. No backend API, schema, database record, model, feature,
threshold, rule, correlation or incident-policy changes were made. Nothing was
pushed or merged. Step 5 files stay uncommitted, awaiting approval before work
on Node Monitoring.
