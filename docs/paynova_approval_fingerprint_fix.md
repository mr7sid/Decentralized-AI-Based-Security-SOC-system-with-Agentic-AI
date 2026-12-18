# PayNova stale-approval correction

## Reproduction and root cause

Read-only inspection of the approved clone's latest PayNova approval (incident 32)
showed that its asset configuration digest matched. The investigation snapshot
also matched the stored approval fingerprint. The current incident differed only
in detection_ids and last_updated: 20 linked observations became 22. The two new
Web observations were benign (prediction 0, risk 0.0006, no triggered rules).

The old approval hash included every linked detection ID and display fields such
as alert_time/description. Consequently a harmless PayNova access check could
invalidate analyst approval. last_updated was already excluded. Ordering of
incident lists and timezone offsets was already normalized, and pending automatic
snapshots already refreshed only before their first worker attempt. Mutable
block state is not part of the asset configuration digest. There was no evidence
of an asset-digest mismatch in the inspected failure.

A separate gap was reproduced: modifying the actual stored detection risk under
an unchanged detection ID did not invalidate the old approval.

The manual investigation form selected user.assets[0], which can be local-soc.
Incident navigation did not carry an asset, so a new investigation could use the
wrong scope and correctly find no authorized evidence.

## Changes

The versioned security-approval-v2 hash is separate from the workflow snapshot
hash. It includes incident identity/source, score/severity, status/verdict,
recorded correlation rules/nodes/attack types, multi-stage flag, asset identity,
and full stored security columns of actionable linked detections (including
IDs, UUIDs, timestamps, rule sets and evidence bindings). It excludes display
summaries, processing timestamps, delivery receipts and benign-only additions.
Actionable uses the unchanged deterministic policy predicate: prediction == 1,
risk_score >= 10, or triggered rules. This changes approval freshness comparison,
not ML/detection/correlation thresholds or policy eligibility.

Missing references, changed actionable evidence, lost attribution and asset
configuration changes still fail closed. Current evidence age, limitations,
incident disposition, citations and active blocks are rechecked by the existing
policy. Enforcement state is not folded into the immutable evidence hash.
Validation takes ingestion's source advisory lock through enforcement writes;
existing target/approval locks and unique execution receipts remain in place.

The worker checks captured evidence against current stored evidence before
issuing a new approval. Existing database records are never converted. Older
unexecuted approvals must be reinvestigated; the investigation version includes
the fingerprint format so this does not reuse an old pending approval. Completed
execution retries continue to return their original receipt.

Manual reinvestigation links retain incident and asset IDs. For users with
multiple assets the form does not silently select the first asset. An omitted
asset resolves only from a unique intersection of explicit evidence bindings,
configured authorized assets and the analyst's asset permissions. Ambiguous or
missing scope requires an explicit selection; source IP is never used to infer
ownership. Existing automatic attribution already uses explicit bindings.

The only test-harness change is a bounded 30-second historical snapshot read
budget instead of 5 seconds, needed for the clone's larger stored ingestion
receipts. Application query/network timeouts remain unchanged.

## Verification

Before fixing: four targeted reproductions failed as expected: benign addition,
bookkeeping refresh, changed detection contents, and missing manual asset scope.
Final complete suite: 337 tests run, 328 passed, 9 existing setup-dependent
tests skipped, zero failures/errors; historical source fingerprints unchanged.
After fixing: eleven new private-schema PostgreSQL regressions passed. They cover
unchanged evidence, duplicates, new/modified actionable evidence, reordering,
bookkeeping, asset configuration, removed bindings, current active enforcement,
manual unique/ambiguous scope, and old approval handling.

Frontend: 30 unit tests passed; production build passed; all 13 agent browser
tests passed, including scope preservation and responsive accessibility checks.
Initial sandbox-restricted frontend and temporary-directory checks were rerun
with the required process/filesystem permissions. No package changes were needed.

Real lifecycle used a newly created private schema in:
127.0.0.1:5432/fyp_soc_phase6c_20261025_173838_02034dc7

The socket-bound 127.0.0.2 client produced real Authentication/Web events. Real
Groq (openai/gpt-oss-20b) and unchanged policy returned REQUEST_BLOCK. The browser
approved, made another harmless HTTP 200 request, executed, verified HTTP 403,
and displayed BLOCK_APPLIED. Services restarted, then the browser confirmed an
unblock with a reason, verified HTTP 200 and displayed UNBLOCKED. Unauthorized
unblock, duplicate unblock, spoofed forwarding headers and management access
checks passed. Audit retained BLOCK_APPLIED, UNBLOCK_REQUESTED, UNBLOCK_VERIFIED.
Both real browser phases passed; test services stopped and private schema removed.
The existing PayNova SQLite database was not opened.

Private local evidence (ignored by Git):
- logs/stale_targeted_final.txt
- logs/stale_final_regression.txt
- logs/stale_frontend_unit.txt
- logs/stale_frontend_build.txt
- logs/stale_frontend_browser.txt
- logs/paynova_integration_723c000097e5427182b47238bc257dbd/report.json
- frontend/block-integration-results/paynova-block-applied.png
- frontend/block-integration-results/paynova-unblocked-desktop.png

Existing clone public data: 8,743 detections and 32 incidents; historical JSON
fingerprints and sequence states matched before/after the real lifecycle.
The original fyp_soc database was never connected to. No claim of an independent
fingerprint comparison on that database is made, because connecting was forbidden.

Unchanged ML artifact SHA-256 values:
- Auth_Node.pkl: A5979FF86385023ACE04FB856592ED377622C9D645DE725BA4917D5D8EC2AA5F
- Network_Node.pkl: DDE30DAC253B3EE1BD89C361C4191DB52CF2DB8615E447B24F1EE0E5A8A0A240
- Web_Node.pkl: 580F5E156529A4788BEF2D79E12E9B7A0E0AF47510AFDCF8797BA72F17ACFC51

No existing database schema was migrated. No historical records, prompts, or
styles were changed. No commits, pushes, merges or operating-system firewall
changes were performed. Migration tests ran only in disposable private schemas.

## Operating limits

Restart an existing running SOC backend/worker to load the code before using it.
Create a fresh investigation for a pre-fix unexecuted approval; it is intentionally
not grandfathered. New actionable evidence after approval still requires renewed
investigation and analyst authorization. Groq remains an external dependency and
can return ALERT or fail; tests do not force its decision. Existing bounded
evidence/age/expiry protections remain in force.


## Files changed

- backend/agent/tools.py: canonical authorization evidence hash.
- backend/agent/service.py: snapshot comparison and versioned approval creation.
- backend/agent/executor.py: source locking and independent freshness/policy checks.
- backend/agent/routes.py: unique authorized asset resolution for manual requests.
- frontend/src/pages/AgentWorkspace.jsx: explicit/resolved asset selection and reinvestigation link.
- tests/test_agent.py: eleven permanent PostgreSQL regression tests.
- tests/run_clone_regression.py: bounded historical verification read timeout.
- frontend/tests/browser/agent.spec.js: asset-resolution and reinvestigation tests.
- frontend/tests/integration/paynova-real.spec.js: real harmless-check reproduction and asset-preservation assertions.
- docs/paynova_approval_fingerprint_fix.md: diagnosis, verification and operating notes.
