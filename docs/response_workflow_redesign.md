# Agent investigation and response workflow

## Information architecture

- AI Investigations: incident/asset summary, AI recommendation, deterministic
  result, current enforcement and next action; followed by navigable assessment,
  policy, evidence, nine-stage workflow, complete snapshot, captured historical
  context, current enforcement/receipts, and paginated chronological audit.
- Response Requests (`/approvals`): six database-backed counters; an independently
  loaded selected request; separate review/approval and execution confirmation;
  a paginated register with captured context and current target state.
- Blocked IPs (`/blocks`): existing scoped lifecycle search/filters, current state,
  simulation distinction, application verification receipts, reasoned/confirmed
  unblock, and complete recorded history.
- Execution receipts, legacy materialized block records and global audit remain
  available in the response-record selector. Backend route and stored status
  names are unchanged.

All returned technical content remains accessible on the same investigation
page. Native expandable sections expose nested records without unformatted JSON
or truncation. Individual passed safeguard outcomes were never stored; the UI
states that limitation instead of inventing a passed-check ledger. Captured
assessment context, current enforcement and current node health are distinct.

## Confirmed causes addressed

1. Approval success cleared selected state and typed fields. The selection was
   also derived solely from the current filtered page. Approval moved the row
   outside Pending and therefore appeared to make it disappear. Selection now
   has a URL identity and independent read; approval switches to the approved
   filter and retains the updated record. Filters/pagination explain exclusions.
2. The previous action hook discarded the confirmed response. UI state waited
   for refresh; refresh could be skipped during an in-flight poll. Confirmed
   mutation results now update the selected view and invalidate earlier reads.
   Cancellable generation-scoped reads prevent late responses restoring Pending.
3. The primary assessment mixed recommendation, policy and historical response
   state. A stored EXECUTED approval does not prove a current real block: it may
   represent a simulation or a block which expired or was removed. New read-only
   views resolve current target state and expose verified receipts separately.
4. Action feedback was a raw string and approval/execution success was not
   explained. Separate confirmations now show context, reason, expiry, duration,
   distinct success/failure messages and technical error details. Existing
   in-flight guards prevent duplicate submissions; server idempotency remains.
5. Investigation audit was limited to the first 100 returned events. A new
   scoped, chronological, server-paginated read keeps all associated stored
   events accessible. Global audit remains available for records with no
   reliable investigation association; missing history is not reconstructed.
6. Unblock and execution verification fields were stored but omitted from the
   block response presentation. They are now returned additively and displayed.
7. A failed application verification can leave a compensated UNBLOCKED material
   row without ever applying a verified block. The new projection distinguishes
   that failure from a successful analyst unblock, reporting NOT_BLOCKED and
   retaining the FAILED receipt.
8. Expiry counts and filters use the same deadline semantics even before the
   worker materializes EXPIRED. `status` remains the actual stored value;
   `effective_status` explains deadline-derived expiry without a write.

9. Current target enforcement may belong to a different approval. The UI now
   identifies that response, keeps this request's approval/execution progress
   separate and does not offer a duplicate block approval. Deterministic evidence
   guards or reused control fixtures are not labelled as a fresh AI review.

## Additive read-only API contracts

All inherit existing loopback/origin/session/asset guards and read-only guarded
clone transactions. SQLAlchemy binds filter values. No new schema or mutation
routes were introduced. Views never approve, execute, expire or reconstruct
history. Existing mutation routes, row/advisory locks, authorization, CSRF,
expiry, evidence freshness, original adapter selection and audit writes remain
unchanged.

- `GET /api/agent/response-requests`
  - Parameters: page (1..10000), page_size (1..100), asset_id, status.
  - Status: PENDING, APPROVED, EXECUTED, REJECTED, EXPIRED. Unsupported/repeated
    parameters return JSON 400. Scope violations return 403.
  - `{data:{items:[request]},meta:{generated_at,pagination:{page,page_size,total_items,total_pages}}}`
  - Each request preserves approval columns and adds effective_status, captured
    incident, analysis, policy, policy_action, reasoning_provider, limitations,
    investigation_status, execution receipt and current enforcement.
- `GET /api/agent/response-requests/summary?asset_id=...`
  - `{data:{needs_decision,approved_ready,blocked,rejected,expired,failed},meta:{generated_at}}`
  - Blocked counts verified real ACTIVE application targets, excluding simulations
    and expired or unverified states. Other counters describe stored request or
    execution categories, not a partition of one total. Execution still rechecks
    evidence/policy; a stored approval count is not proof of current eligibility.
- `GET /api/agent/response-requests/{approval UUID}`
  - `{data:request,meta:{generated_at}}`, adds freshness containing evidence_matches,
    asset_matches, expired and checked_at. Missing/out-of-scope records return
    404. This never grants execution permission; the existing executor rechecks.
- `GET /api/agent/investigations/{UUID}/audit?page=1&page_size=25`
  - Same paginated envelope, ascending (created_at,id), scoped associated job,
    approval, execution and known block audit records; no fixed 100-event ceiling.
- Existing investigation detail adds `enforcement`.
- Existing block lifecycle output adds `verification`, `unblock_result` and
  `execution_detail`; all previous fields remain intact.

Current enforcement contains status, enforced (true/false/null), simulated,
checked_at, asset_id, source_ip, materialized record, execution and verification.
UNKNOWN/VERIFYING do not claim success. Receipt HTTP codes describe the actual
recorded verification, not a fabricated continuous availability probe.

## Security and data preservation

The previously committed security-approval-v2 evidence hash and asset-preserving
manual reinvestigation are unchanged. No ML model/features/thresholds, correlation
weights, Groq prompts, approval policy, enforcement adapter or DB schema changes.
No original fyp_soc connection. Only the explicitly approved clone and fresh
private schemas are used. Historical public rows and sequences are fingerprinted
before/after controlled tests. Test services are cleaned up; no collector, host
firewall or external enforcement is enabled.

Negative HTTP guard fixtures are NEW private-schema test records, labelled
`controlled_guard_fixture_reusing_captured_assessment`; they reuse genuine local
observations and a captured assessment to exercise predictable guards. They are
not presented as additional Groq investigations. The main lifecycle uses real
PayNova traffic, ML nodes, correlation, Groq and analyst UI, without interception.

## Verification artifacts

- Backend: logs/response_backend_final.txt and logs/clone_regression_report.json.
- Frontend unit/build: logs/response_frontend_unit_final.txt and response_frontend_build_final.txt.
- Final response browser check: logs/response_browser_scope_final.txt.
- Full browser suite: logs/response_browser_full.txt.
- Responsive state/dialog screenshots: frontend/block-integration-results/response-workflow/.
- Live lifecycle/guard report: the final logs/paynova_integration_*/report.json,
  identified in the final verification summary.

Browser fixtures are used ONLY in tests. No application fallback statistics,
AI decisions, history, actions or telemetry were invented. Screenshots prefixed
`real-` use the running local backend; ordinary state captures use synthetic test
fixtures. Technical information is expandable, never permanently discarded.

## Final verification

- Backend: 346 tests run, 337 passed, nine existing setup-dependent skips,
  zero failures/errors, historical source fingerprints unchanged.
- Frontend unit: 39 passed; production build passed.
- Complete frontend browser suite: 110 passed.
- Final response-only polish: all 28 affected browser regressions passed again,
  including mobile timestamp bounds, console errors, accessibility and focus.
- Final request-attribution follow-up: all 16 response-workflow browser cases
  passed, including a new different-request/current-target block regression.
- Desktop/tablet/mobile widths: 1440, 1024, 820, 390 and 320 pixels where relevant;
  final state matrix explicitly covers 1440, 820, 390 and 320.
- Real combined run: apply, remove-after-restart and guard browser phases all
  passed. CRITICAL incident and real Groq REQUEST_BLOCK; approval did not block;
  execution verified HTTP 403; restart retained the block; reasoned confirmed
  unblock verified HTTP 200. Duplicate approval/execution/unblock, logout/login,
  refresh, forged forwarding headers and unauthorized asset/role checks passed.
- HTTP guards: rejected execute 409; expired approve/execute 409; changed
  actionable evidence execute 409; unavailable PayNova execution 502, followed
  by verified accessible HTTP 200 with no successful block recorded.
- Final live report:
  `logs/paynova_integration_c78c14c8893a4abb8e329c053a7afe19/report.json`.
- All temporary SOC/PayNova services stopped and disposable schemas removed.
  PostgreSQL remains running. No live collector or host firewall was enabled.
- Existing clone public detections/incidents: 8,743 and 32; JSON fingerprints and
  sequence states matched before/after. All writes targeted new private schemas.
- Original fyp_soc was never connected to. All three model SHA-256 values match.

Initial browser failures were selectors matching both readable summaries and
expandable technical copies; selectors were scoped without dropping content.
A negative HTTP fixture initially omitted actionable evidence added by an earlier
control. The executor correctly rejected it; fixture capture was corrected,
without changing security checks. One test run encountered a transient Windows
startup heartbeat JSON read. The integration harness now retries that specific
startup failure once after stopping its own profile; the launcher is unchanged.
The final live run did not need that retry.

## Remaining limits and deployment notes

- Individual passed safeguards were not persisted historically. The aggregate
  policy result is shown honestly; no per-check ledger is reconstructed.
- EXECUTED is displayed as an execution record, separately from current verified
  blocking, because simulations, expiry and unblocking can follow execution.
- Freshness read results are informational snapshots. Mutation endpoints remain
  the authority and can refuse an action if new evidence arrives afterward.
- Existing query limits/timeouts and external Groq availability still apply.
- Nine baseline tests need separate archive/HTTP setup and remain skipped; the
  dedicated live PayNova HTTP/browser runner was exercised independently.
- All screenshot/report artifacts are private ignored test outputs. A clean clone
  will need tests rerun to regenerate them.
- Restart an existing backend/worker/frontend process to load the new code.
- Git branch repair/auth-phase2; HEAD stays at the previously approved commit
  e9daa9453efb8c7ebb0549f720a00052553d706d. No commit, push or merge for this task.

## Screenshot gallery (synthetic test fixtures)

All technical values below are representative fixtures, not production telemetry.


| State | Desktop | Mobile |
|---|---|---|
| investigation | [1440px](../frontend/block-integration-results/response-workflow/investigation-1440.png) | [390px](../frontend/block-integration-results/response-workflow/investigation-390.png) |
| pending | [1440px](../frontend/block-integration-results/response-workflow/pending-1440.png) | [390px](../frontend/block-integration-results/response-workflow/pending-390.png) |
| approved | [1440px](../frontend/block-integration-results/response-workflow/approved-1440.png) | [390px](../frontend/block-integration-results/response-workflow/approved-390.png) |
| blocked | [1440px](../frontend/block-integration-results/response-workflow/blocked-1440.png) | [390px](../frontend/block-integration-results/response-workflow/blocked-390.png) |
| rejected | [1440px](../frontend/block-integration-results/response-workflow/rejected-1440.png) | [390px](../frontend/block-integration-results/response-workflow/rejected-390.png) |
| expired | [1440px](../frontend/block-integration-results/response-workflow/expired-1440.png) | [390px](../frontend/block-integration-results/response-workflow/expired-390.png) |
| failure | [1440px](../frontend/block-integration-results/response-workflow/failure-1440.png) | [390px](../frontend/block-integration-results/response-workflow/failure-390.png) |
| unblocked | [1440px](../frontend/block-integration-results/response-workflow/unblocked-1440.png) | [390px](../frontend/block-integration-results/response-workflow/unblocked-390.png) |
| approval-confirmation | [1440px](../frontend/block-integration-results/response-workflow/approval-confirmation-1440.png) | [390px](../frontend/block-integration-results/response-workflow/approval-confirmation-390.png) |

Actual local backend captures include `real-approved-390.png`,
`real-executed-390.png`, and `real-{rejected,expired,stale,failure}-{1440,390}.png`
in the same directory, plus `frontend/block-integration-results/paynova-block-applied.png`
and `paynova-unblocked-{desktop,tablet,mobile,small-mobile}.png`.

## Unchanged ML model hashes

- `Auth_Node.pkl`: `A5979FF86385023ACE04FB856592ED377622C9D645DE725BA4917D5D8EC2AA5F`
- `Network_Node.pkl`: `DDE30DAC253B3EE1BD89C361C4191DB52CF2DB8615E447B24F1EE0E5A8A0A240`
- `Web_Node.pkl`: `580F5E156529A4788BEF2D79E12E9B7A0E0AF47510AFDCF8797BA72F17ACFC51`

## Exact changed-file inventory

Modified:

- `backend/agent/block_management.py`
- `backend/agent/routes.py`
- `frontend/src/components/InvestigationStages.jsx`
- `frontend/src/hooks/useAgentAction.js`
- `frontend/src/hooks/useReadOnlyResource.js`
- `frontend/src/layouts/AppLayout.jsx`
- `frontend/src/pages/AgentWorkspace.jsx`
- `frontend/src/pages/BlockManagement.jsx`
- `frontend/src/services/agent.js`
- `frontend/tests/agent.test.js`
- `frontend/tests/browser/agent-fixtures.js`
- `frontend/tests/browser/agent.spec.js`
- `frontend/tests/browser/final-design.spec.js`
- `frontend/tests/browser/foundation.spec.js`
- `frontend/tests/browser/graphite-theme.spec.js`
- `frontend/tests/integration/agent-real.spec.js`
- `frontend/tests/integration/block-real.spec.js`
- `frontend/tests/integration/paynova-real.spec.js`
- `tests/run_paynova_integration.py`
- `tests/test_agent.py`

Created:

- `backend/agent/response_views.py`
- `docs/response_workflow_redesign.md`
- `frontend/src/components/ResponsePrimitives.jsx`
- `frontend/src/pages/AgentInvestigation.jsx`
- `frontend/src/pages/ResponseRequests.jsx`
- `frontend/src/services/responseWorkflow.js`
- `frontend/src/styles/response-workflow.css`
- `frontend/tests/browser/response-workflow.spec.js`
- `frontend/tests/responseWorkflow.test.js`
