# Dashboard login origin fix — 10 November 2026

## Root cause and running-browser evidence

The managed backend allowed only `http://127.0.0.1:5173`. Chrome opened at `http://localhost:5173` correctly sent `Origin: http://localhost:5173`; that exact origin was absent from the allowlist. The relative frontend API client called the same frontend host's `/api/agent/session`, and Vite forwarded it to `http://127.0.0.1:5000` without rewriting Origin. Flask correctly returned ORIGIN_DENIED. The listening backend PID matched the managed default profile, rather than a second backend.

Before the fix, actual Chrome diagnostics recorded:

| Frontend / browser Origin | Login diagnostic result |
| --- | --- |
| `http://127.0.0.1:5173` | HTTP 401, credential validation reached |
| `http://localhost:5173` | HTTP 403, ORIGIN_DENIED |

The separate reported denial on the numeric address could not be reproduced: it already passed the origin guard during investigation. No speculative cache/proxy explanation is claimed. The diagnostics deliberately use an empty password, rejected before persistent login-attempt tracking; a diagnostic 401 is expected and is not a successful authenticated login.

## Permanent change

`backend/testing/managed.py` now explicitly configures both `http://127.0.0.1:<frontend port>` and `http://localhost:<frontend port>`. The port remains the configured managed port, including isolated runs. No wildcard, arbitrary local port, client-derived allowlist, origin rewriting, credential reset or bypass was added. `backend/agent/auth.py`, Flask origin/localhost validation, CSRF and authentication are unchanged.

Managed readiness now performs anonymous session GETs carrying both actual frontend Origin values. A backend that rejects either supported origin cannot report full readiness. The previous checks only made origin-free requests, so seven READY results did not prove browser login compatibility.

The existing default profile was restarted through the guarded lifecycle manager. It still targets `127.0.0.1:5432/fyp_soc_phase6c_20261025_173838_02034dc7`, schema public, central port 5000 and frontend port 5173. Automatic investigation stayed enabled; packet capture stayed disabled. PayNova and unrelated processes were not stopped or reconfigured. All readiness checks, including frontend_origins, pass. The normal profile remains running for the user.

## Browser verification

On the restarted normal dashboard, actual Chrome POSTs from both URLs now reach credential validation without ORIGIN_DENIED. See `logs/login-origin-before.json` and `logs/login-origin-after.json` for the exact page Origin, browser API destination and response code. Normal account credentials were neither requested nor changed.

Successful authentication was separately verified through the actual React sign-in form, Vite proxy, Flask sessions and PostgreSQL using disposable credentials in a private clone schema. Both hostnames returned HTTP 200 and displayed Agent investigations. Reload retained the authenticated session. A cookie-authenticated mutation without CSRF returned CSRF_DENIED/403; UI sign-out succeeded with CSRF. Foreign origins and unconfigured local ports remained denied. No frontend request interception was used.

Both browser tests passed. Report: `logs/complete_integration_a4565abc1e9845f6a49c1f7cafebe82d/report.json`; browser output: the same directory's `login-browser.txt`. Temporary services stopped and their private schema was removed. Historical clone fingerprints, sequences and existing 4,766 detections/17 incidents remained unchanged. Screenshots: `frontend/block-integration-results/login-127.png` and `login-localhost.png`.

Three permanent unit regressions reproduce the missing localhost allowlist and missing readiness check before the fix, and verify foreign/null/malformed origins, wrong local ports and nonlocal socket peers remain denied afterward. Initial result: one failure and one error from the missing readiness check; after fix, all three pass. A sandbox-only temporary-directory permission failure was rerun successfully outside that restriction.

Frontend unit tests: 26 passed. Production build passed. Full backend regression: 326 discovered, **317 passed, nine skipped, zero failures/errors**, including existing PayNova enforcement tests. Output is in `logs/login-origin-regression.txt`; the final summary/fingerprints are in `logs/clone_regression_report.json`. The nine skips are pre-existing service/backup checks requiring separate configuration or another database. No original `fyp_soc` connection, model/feature change, correlation change, PayNova enforcement change, migration, commit or push occurred. All three ML hashes match the pre-task values.

## Changed files

- `backend/testing/managed.py` — explicit two-origin configuration and origin-aware readiness.
- `tests/test_login_origins.py` — configuration/readiness/local security regressions.
- `tests/run_complete_integration.py` — optional `--login-dashboard` isolated verification mode.
- `frontend/tests/integration/login-real.spec.js` — real browser login/session/logout/CSRF/origin checks for both hostnames.
- `frontend/tests/integration/login.playwright.config.js` — isolated browser test configuration.
- `frontend/tests/integration/probe-login-origin.mjs` — credential-free running-browser diagnostic.
- `docs/login_origin_fix.md` — this report.

Other existing uncommitted work is preserved. The application frontend and API proxy were not changed.

## Reproduce verification

```powershell
Set-Location D:\Fyp
.\venv\Scripts\python.exe -B -m backend.testing.managed status --profile default
.\venv\Scripts\python.exe -B -m unittest discover -s tests -p test_login_origins.py -v
.\venv\Scripts\python.exe -B -u tests\run_complete_integration.py --login-dashboard
Set-Location D:\Fyp\frontend
node tests/integration/probe-login-origin.mjs
npm test
npm run build
```

Use the existing analyst credentials to sign into either normal dashboard URL. Successful automated login used isolated test credentials, not the user's normal account. Standalone backend launches outside the managed profile still require an explicit `DASHBOARD_FRONTEND_ORIGINS` configuration and intentionally fail closed without it.
