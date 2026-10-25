AEGIS SOC CONSOLE - PHASE 8 STEP 2
================================

Scope
-----
React/JSX, Vite, Tailwind CSS, React Router, Recharts and Lucide React.
This release establishes the design system, reusable components, application
shell, navigation and page shells. No stored security-record view is connected
yet. No sample detections, incidents, AI decisions or approvals ship with it.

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

Page navigation sends NO API requests. Only the explicit Check connection
button calls /health and /ready. Connection status is not detection-node
availability. Backend readiness does not imply loaded dashboard records.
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
/command-center      SOC Command Center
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
                       Recharts container, tooltip and chart theme for Step 3.
                       No invented series or activity charts are rendered.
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
  npm.cmd test         API client unit tests (Node built-in test runner).
  npm.cmd run test:ui  Headless Chrome/Playwright + axe accessibility tests.
The browser suite uses installed Google Chrome (channel: chrome). It starts
and stops only its Vite test server. If Chrome is absent, install an appropriate
browser or change the local test channel; it does not download one silently.
Test-only route intercepts simulate health/readiness, including failures.
They do not enter application code, and do not use fyp_soc or any live services.
Tests cover every navigation section at 1440, 820, 390 and 320 CSS-pixel widths,
document overflow, active navigation, deep links, mobile menu, focus behavior,
filters, unavailable counts, explicit requests and WCAG A/AA automated checks.
Screenshots are saved to test-results/screenshots (ignored by Git).
Playwright HTML reports and traces are ignored by Git too.

Limitations
-----------
Filtering controls retain/reset local view settings, but do not filter records
until Step 3 integration. Unavailable counts show a dash, never a fabricated
zero. Pagination is inactive until an actual record total is supplied.
The topology diagram describes the known architecture; it is not live health.
Loading/error states are exercised through explicit connection checks.
Automated accessibility checks are not a full screen-reader/manual audit.
No real-data charts, incident actions, exports or global search are promised
by this foundation. The build is not a production deployment configuration.

Step 2 verification results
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
