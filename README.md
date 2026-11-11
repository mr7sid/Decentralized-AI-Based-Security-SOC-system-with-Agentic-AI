# Decentralized AI SOC System with Agentic AI

SOC Dashboard combines three Flask detection nodes, trained ML artifacts,
rule-based detection, PostgreSQL event persistence, cross-node correlation,
incident management, LangGraph/Groq investigations, human approval and
asset-scoped application enforcement. The React frontend reads Flask APIs;
it never connects directly to PostgreSQL.

## Source layout

| Directory | Contents |
| --- | --- |
| `backend/nodes/` | Authentication, Network and Web feature builders, rules, models and HTTP services |
| `backend/correlation/`, `backend/incidents/` | Correlation and incident processing |
| `backend/agent/` | Guarded investigations, authentication, approvals, enforcement and audit persistence |
| `database/` | SQLAlchemy models, inspection, explicit migrations and rehearsal helpers |
| `frontend/` | SOC Dashboard, npm lockfile, unit and browser tests |
| `models/` | Three trained inference artifacts, retained unchanged |
| `integrations/paynova/` | PayNova integration module, explicit configuration helper and controlled test client |
| `tests/` | Regression and isolated PostgreSQL/HTTP integration tests |
| `docs/` | API contracts, provisioning, migration safety and integration documentation |

## Restore a development checkout

The demonstrated workstation uses Windows PowerShell, Python 3.13, Node/npm
and a separately installed local PostgreSQL server. The repository contains
source and model artifacts, not database records, credentials or a provisioned
PostgreSQL instance. Dependency installation requires package-registry access.

```powershell
Set-Location D:\Fyp
if (-not (Test-Path .\venv\Scripts\python.exe)) { py -3.13 -m venv venv }
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe -m pip install --target logs/agent_dependencies -r requirements-agent.lock.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
Set-Location frontend
npm.cmd ci
npm.cmd test
npm.cmd run build
```

Populate the ignored `.env` locally; the example has no usable credentials.
Do not overwrite an existing environment. Core and agent dependencies are
separate because the managed launcher adds `logs/agent_dependencies` to
`PYTHONPATH`, preserving the trained model runtime.

## Database and privileged workflows

Provision an isolated database, tables and least-privilege roles explicitly
before starting database-backed services. Importing the backend does not create
or migrate tables. See [the migration plan](docs/phase6a_migration_plan.md),
[event identity](docs/event_identity.md), and
[agent provisioning](docs/agent_system.md). There is no automatic migration,
database restore or credential provisioning on checkout.

The managed stack and agent enforce the approved local clone identity
`127.0.0.1:5432/fyp_soc_phase6c_20261025_173838_02034dc7`.
This is an existing safety constraint, not a portable production configuration.
Do not point the application or tests at an unrelated or production database.
Original `fyp_soc` records and backups are deliberately absent from Git.

`start_full_soc.ps1` and `stop_full_soc.ps1` wrap the managed lifecycle. After
reviewing/provisioning the environment, their Python equivalent is:

```powershell
.\venv\Scripts\python.exe -B -m backend.testing.managed start --profile default
.\venv\Scripts\python.exe -B -m backend.testing.managed status --profile default
.\venv\Scripts\python.exe -B -m backend.testing.managed stop --profile default
```

Review [backend/demo verification](docs/backend_demo_verification.md) and
[frontend startup guidance](frontend/README.txt) before running services.
Never expose the local dashboard publicly without a separate security review.
Analyst authentication, CSRF, roles, asset permissions and explicit approval
remain required for privileged actions. Groq access requires an operator-provided
key and explicit evidence-sharing opt-in; no key is included.

## PayNova and model artifacts

The separate PayNova application at `D:\PayNova` is not part of this repository.
Its integration source inside `integrations/paynova/` is included; installation
hooks, secrets and application setup are documented in
[PayNova enforcement](docs/paynova_enforcement.md). No host firewall changes are
required. Real application enforcement and simulations remain distinct.

The tracked `.pkl` files are existing project inference artifacts, not raw
training datasets or database exports. Load only trusted copies. Training data
and a complete training pipeline are not included, so this checkout supports
the existing inference workflow rather than rebuilding the models from scratch.

## Tests and private files

Frontend browser tests use Playwright/Chrome and synthetic fixtures. See
`frontend/README.txt`; choose an unused loopback fixture port if 5173 is occupied.
The Graphite test checks colors, accessibility and console errors on fresh
checkouts. Its optional historical geometry comparison requires a local baseline
and explicit `SOC_GRAPHITE_COMPARE_GEOMETRY=1`; old-theme screenshots are not
required for the standard test suite and are not published.
The full backend runner `tests/run_clone_regression.py` uses disposable private
schemas in the approved clone and verifies historical fingerprints/sequences.
It requires explicit local database provisioning. It does not target `fyp_soc`.

Credentials, `.env`, virtual environments, npm dependencies, logs, browser
artifacts, build output, local databases, packet captures and PostgreSQL dumps
are excluded. Referenced `logs/` evidence is intentionally private and is not
part of a fresh clone; the relevant tests and scripts are included.
