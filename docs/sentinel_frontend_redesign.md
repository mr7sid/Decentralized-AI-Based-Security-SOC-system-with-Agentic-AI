# Sentinel SOC frontend redesign

Completed in the existing React/Vite project on 10 November 2026, Asia/Karachi. **Sentinel SOC — AI-Powered Security Operations** is display identity only. The project remains Decentralized AI SOC System with Agentic AI. Internal service names, assets, API paths and backend security/enforcement configuration are unchanged.

## Interface and page design

The shared visual layer in `src/styles/refinement.css` was replaced with a coherent navy/slate system using the existing CSS tokens, Inter interface font and JetBrains Mono identifiers. It uses restrained cyan, subtle borders, consistent card spacing, compact controls, sticky table headings, visible focus and semantic green/amber/red states. No dependency or stock imagery was added. Existing route-specific layout styles remain scoped.

Navigation is grouped into Overview, Security Monitoring, AI & Response and Records. The unselected investigation placeholder remains reachable at its original route but no longer duplicates the incident workflow in the sidebar. Audit History uses the existing `/approvals?records=audit` view and `/api/agent/audit` data, not an invented endpoint. Nested headers link real record ancestors; the Workspace/Operations breadcrumb chain is removed. Header connectivity is backed by `/health` and `/ready`, the clock is PKT, and authenticated account/logout controls share the same session as agent pages. The Help button still opens real connectivity checks and guidance, now accurately describing existing analyst authentication.

- **Command Center:** six compact KPI cards, actionable queues and recent incidents precede analytics. Real links retain the selected UTC interval when opening incident/detection registers. Stacked count bars show actual buckets without line interpolation; zero/sparse activity remains honest. Severity counts/percentages describe current incident severity, never invented severity at creation. Three compact node cards separate reachable service health, stored events and unavailable telemetry.
- **Incidents and incident investigation:** consistent filters/tables, PKT fields, score/severity/status distinctions, expandable evidence, UTC tooltips and meaningful AI/approval navigation. Related activity is an expandable chronological view of the current evidence page's actual detection timestamps. It is explicitly not a reconstructed incident-change history. Unreturned asset ownership is not guessed.
- **Detection Explorer and details:** existing search, supported filters, server-side sorting/pagination, structured correlation snapshots and legacy UUID handling remain intact. Node prediction, raw ML confidence, node risk and stored correlation severity remain separate concepts.
- **AI Investigations:** overview facts, source/asset/provider where stored, a nine-stage stepper derived strictly from `state.completed`, readable assessment, citations, policy reasons and uncertainty. Unrecorded stages are not marked complete or animated. Reported assessment confidence is explicitly not a calibrated probability. Actual retry/queue/evidence-attestation controls remain authorized backend calls.
- **Human Approvals:** selected records load their actual stored investigation for context. Approve Request, Reject Request and separate Execute Approved Block/Execute approved simulation actions retain reasons, confirmation, role checks and CSRF. Approval is never presented as an already applied block. VERIFYING remains distinct from EXECUTED.
- **IP Block Management:** active/historical records, original actor/reason/incident, verified state, expiry, PKT dates, confirmation dialog and audited unblock remain integrated. BLOCK_SIMULATED, BLOCK_APPLIED, VERIFYING, EXECUTION_FAILED, UNBLOCKED and EXPIRED remain distinct. PayNova adapters and enforcement logic were not edited.
- **Audit History / Node Monitoring:** existing data sources and pagination remain available with the shared styling and timezone. Missing node model-load or collector state is labeled not supplied, rather than inferred from healthy HTTP responses.

## Data contracts and refresh

Dashboard statistics still come from the existing overview, incidents, trends, severity and nodes APIs. Total detections/unresolved/critical counts describe the selected interval; severity/status are current stored values for incidents created in that interval. Critical-new attention counts use the supported severity=CRITICAL/status=NEW incident query. Pending approvals, active block records and failed receipts use existing authenticated agent list pagination totals with bounded page sizes. These are **current authorized-asset counts**, not historical range statistics. Active records can include simulation and are labeled accordingly. Anonymous or failed reads show unavailable/sign-in-required states, not invented zeros.

One analyst-session provider replaces repeated status/session reads across agent pages and the header. Supplemental response reads occur only on the Command Center, with authenticated calls only after sign-in. Existing resource hooks abort obsolete reads, clear failed/offline data, cancel on unmount and prevent overlapping refreshes. The existing default 10-second dashboard refresh and configurable controls remain. Last successful refresh is only displayed for a fully successful primary dashboard read. No response action runs from a dashboard summary.

## PKT conversion

`src/services/time.js` centralizes `Asia/Karachi` formatting. A stored UTC timestamp and an equivalent +05:00 timestamp display identically, for example `10 Nov 2026, 02:50 PM PKT`. Offset-free legacy datetime strings are interpreted as UTC, not the browser's timezone. Invalid/missing values produce a clear unavailable state. Unit cases include an existing offset, basic ISO offset, midnight/day rollover and invalid dates.

Custom date controls show PKT and convert their wall-clock input back to UTC before writing the existing from/to query parameters. Existing UTC URL ranges are converted for the controls without changing the initial API instants. Date controls retain minute precision. Record sorting remains server-side; the optional evidence activity view sorts actual parsed instants. Backend chart bucket boundaries and stored timestamps are not changed; PKT only changes labels/tooltips. UTC is available in record-time tooltips where useful.

## Verification and evidence

Frontend unit results: **30 passed, zero failed**. Production build passed. Full backend regression: **326 discovered; 317 passed, nine pre-existing skips, zero failures/errors**. It used fresh private schemas in the approved clone; before/after public counts, fingerprints and sequences matched (4,798 detections and 18 incidents at this run). The original `fyp_soc` was never selected. ML SHA-256 values match the prior recorded values for all three artifacts.

Actual Chrome sign-in, authenticated session reload, missing-CSRF rejection, forbidden-origin rejection and logout passed for both 127.0.0.1 and localhost against a temporary managed profile and private clone schema. Report: `logs/complete_integration_7a399627301a42ec97cdb33aaa742ebe/report.json`. This run performed no investigation, Groq call, block or unblock; its services stopped and its own schema was removed.

Read-only screenshots were also captured from the existing running clone-backed profile using **actual stored records**, with all API mutations blocked by the capture script. Evidence: `logs/sentinel-real-readonly.json`; screenshots under `frontend/block-integration-results/sentinel-real-{command,incidents,detections,nodes}.png`. The normal profile remains available through the existing managed startup scripts.

The expanded browser matrix contains **81 scenarios, all passed**, covering original functionality, 1440/1024/820/390/320 widths, keyboard navigation, automated WCAG checks, console/page errors, dialogs, offline/error/recovery, PKT filters, approval/execution separation, audit navigation and confirmed unblock. Security action visual tests use intercepted, test-only fixtures and never contact real enforcement. Final complete results are in `logs/sentinel_browser_verified.txt`; earlier diagnostic runs are retained separately and are not represented as final passes. A final sparse-severity-map correction distinguishes a genuine zero from an unavailable overview; its **14 Command Center rechecks passed** (`logs/sentinel_command_verified.txt`). Final fixture-consistency and screenshot checks also passed **9/9** (`logs/sentinel_screenshots_verified.txt`); those fixtures use internally consistent counts and current active-block deadlines.

Browser testing exposed a genuine development-tooling defect: Vite treated generated Playwright HTML snapshots/reports as application files and repeatedly reloaded open pages, interrupting scans and lazy-route loading. `vite.config.js` now excludes the three generated artifact directories from watching. Tailwind class detection is explicitly limited to application source using its [documented source-base configuration](https://tailwindcss.com/docs/detecting-classes-in-source-files). A permanent browser regression creates a generated HTML snapshot and asserts that no page navigation occurs. Browser assertions allow a normal cold lazy-module load without disabling any visibility/security/accessibility checks. The API proxy, port and host restrictions are unchanged.

Final screenshots include `frontend/test-results/screenshots/sentinel-{command,investigation,approval,block}-{1440,1024,820,390,320}.png`, plus existing incident/detection/node screenshots. Desktop and mobile Command Center/investigation/block views were visually inspected; automated checks cover all requested widths. Early visual review caught and corrected oversized node cells and the legacy joined KPI-strip border. Mobile tables expose a visible horizontal-scroll hint instead of hiding fields.

Logs: `logs/sentinel_unit.txt`, `sentinel_build.txt`, `sentinel_backend_regression.txt`, `sentinel_login_integration.txt`, `sentinel_browser_verified.txt`. Earlier attempts are retained in `sentinel_browser_{initial,final,recheck,stable}.txt`. Checks are headless Chrome and automated accessibility, not a claim of Safari/Firefox, physical-device or screen-reader certification. Missing backend telemetry, asset relationships and incident status history remain explicit limitations. Real Groq/PayNova enforcement was not executed merely to test styling; existing backend tests and safe UI fixture interactions verify preserved contracts.

## Exact task file inventory

Updated application files:

```text
frontend/index.html
frontend/vite.config.js
frontend/playwright.config.js
frontend/src/App.jsx
frontend/src/components/IncidentControls.jsx
frontend/src/components/ui.jsx
frontend/src/hooks/useCommandCenter.js
frontend/src/layouts/AppLayout.jsx
frontend/src/pages/AgentWorkspace.jsx
frontend/src/pages/BlockManagement.jsx
frontend/src/pages/CommandCenter.jsx
frontend/src/pages/DetectionDetails.jsx
frontend/src/pages/DetectionExplorer.jsx
frontend/src/pages/IncidentInvestigation.jsx
frontend/src/pages/IncidentManagement.jsx
frontend/src/pages/NodeMonitoring.jsx
frontend/src/services/incidents.js
frontend/src/services/commandCenter.js
frontend/src/styles/refinement.css
frontend/src/styles/tokens.css
```

New reusable application files:

```text
frontend/src/components/ApprovalEvidence.jsx
frontend/src/components/InvestigationStages.jsx
frontend/src/components/RelatedActivity.jsx
frontend/src/hooks/useAnalyst.jsx
frontend/src/hooks/useResponseSummary.js
frontend/src/services/time.js
```

Updated tests:

```text
frontend/tests/browser/agent.spec.js
frontend/tests/browser/command-center.spec.js
frontend/tests/browser/command-fixtures.js
frontend/tests/browser/detections.spec.js
frontend/tests/browser/foundation.spec.js
frontend/tests/browser/incidents.spec.js
frontend/tests/browser/operations.spec.js
frontend/tests/browser/shell.spec.js
frontend/tests/integration/block-real.spec.js
frontend/tests/integration/paynova-real.spec.js
```

New tests/capture utility:

```text
frontend/tests/browser/block-fixtures.js
frontend/tests/browser/sentinel.spec.js
frontend/tests/integration/read-only-design.mjs
frontend/tests/time.test.js
```

Documentation: this report and `frontend/README.txt`. `logs/sentinel_file_inventory.json` records comparison against the pre-task frontend checkpoint. Existing unrelated uncommitted work was preserved. No backend, PayNova, .env, startup script, dependency manifest, model, schema, scoring, prompt, provider or security-policy file was changed by this task. No commit, push or merge was performed.

## Run the existing application and checks

Use the existing guarded `start_full_soc.ps1` / `stop_full_soc.ps1` lifecycle. Windows machines that block direct scripts can use the unchanged Python manager:

```powershell
Set-Location D:\Fyp
.\venv\Scripts\python.exe -B -m backend.testing.managed status --profile default
# If the profile is stopped:
.\venv\Scripts\python.exe -B -m backend.testing.managed start --profile default
```

The frontend is served at `http://127.0.0.1:5173` or `http://localhost:5173`, using existing analyst credentials for agent workflows. No new account was installed. Build/unit checks from `D:\Fyp\frontend` remain `npm test` and `npm run build`. Browser fixtures use `npm run test:ui` with an unused `SOC_FRONTEND_FIXTURE_PORT` if the normal profile occupies 5173. Real login integration remains `tests/run_complete_integration.py --login-dashboard`; full backend verification remains `tests/run_clone_regression.py`, both run with the existing virtual-environment Python.
