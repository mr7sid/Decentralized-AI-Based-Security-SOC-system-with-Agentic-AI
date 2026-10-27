SOC DASHBOARD - PHASE 8 STEP 3
================================

Scope
-----
React/JSX, Vite, Tailwind CSS, React Router, Recharts and Lucide React.
The Command Center is connected to five existing read-only dashboard APIs.
Other pages remain foundation shells. No sample detections, incidents, AI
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
and nodes. Other page shells send no record requests. The topbar reports the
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
/incidents           Incident Management
/investigation       Incident Investigation entry shell
/incidents/:id       Incident Investigation deep-link shell
/detections          Detection Explorer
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

Final Step 3 verification results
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
