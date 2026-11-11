"""Browser -> Vite -> real Flask dashboard -> disposable PostgreSQL.

Seeds synthetic records only in a brand-new cluster; never loads .env in the
runner, connects to fyp_soc, launches collectors or invokes ingestion. The
existing guarded HTTP service launcher suppresses dotenv before app import.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from uuid import UUID, uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from run_http_integration import Services, free_port


def main():
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    binaries = os.environ.get("SOC_TEST_POSTGRES_BIN")
    def binary(name):
        value = str(Path(binaries) / (name + ".exe")) if binaries else shutil.which(name)
        if not value:
            raise RuntimeError("PostgreSQL binary unavailable: " + name)
        return value
    identity = uuid4().hex
    artifacts = ROOT / "logs" / ("frontend_integration_" + identity)
    artifacts.mkdir()
    report = dict(production_database_used=False, collectors_started=False, ingestion_called=False)
    def save():
        (artifacts / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="soc-frontend-") as location:
        temporary = Path(location).resolve()
        data = temporary / "data"
        assert data.parent == temporary and temporary.name.startswith("soc-frontend-")
        excluded = {5432, 5000, 5002, 5003, 5004, 5173, 5183}
        port = free_port(excluded)
        ports = {name: free_port(excluded) for name in ["central", "auth", "network", "web"]}
        frontend = free_port(excluded)
        name = "soc_phase7_frontend_" + identity  # Required by existing guarded service launcher.
        config = dict(database=name, db_port=port, ports=ports)
        report.update(database=name, database_port=port, service_ports=ports, frontend_port=frontend)
        started, services = False, None
        try:
            subprocess.run([binary("initdb"), "-D", str(data), "-U", "soc_test", "-A", "trust", "--no-locale", "-E", "UTF8"], check=True, capture_output=True, creationflags=flags)
            started = True
            subprocess.run([binary("pg_ctl"), "-D", str(data), "-l", str(temporary / "postgres.log"), "-o", f"-h 127.0.0.1 -p {port} -F", "-w", "start"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, creationflags=flags, timeout=90)
            import psycopg2
            admin = psycopg2.connect(host="127.0.0.1", port=port, user="soc_test", dbname="postgres")
            admin.autocommit = True
            try:
                with admin.cursor() as cursor:
                    cursor.execute('CREATE DATABASE "' + name + '"')
            finally:
                admin.close()
            from flask import Flask
            from database.db import db
            from database.models import Detection, Incident
            app = Flask("disposable_frontend_fixture")
            assert name.startswith("soc_phase7_frontend_") and port != 5432
            app.config["SQLALCHEMY_DATABASE_URI"] = f"postgresql://soc_test@127.0.0.1:{port}/{name}"
            db.init_app(app)
            now = datetime.now(timezone.utc)
            nodes = ["authentication_node", "network_node", "web_node"]
            with app.app_context():
                db.create_all()
                for index in range(33):
                    node = nodes[index % 3]
                    db.session.add(Detection(node=node, source_ip="192.0.2.20", prediction=index % 2,
                        attack_type="Isolated " + node + " observation", ml_confidence=0 if index == 0 else .8,
                        risk_score=0 if index == 0 else 65 + index % 20, triggered_rules=[] if index == 0 else ["ISOLATED_TEST_RULE"],
                        timestamp=now - (timedelta(days=2) if index == 0 else timedelta(minutes=index + 1)),
                        event_id=None if index == 0 else str(UUID(f"00000000-0000-4000-8000-{index + 1:012d}"))))
                db.session.flush()
                for index in range(2):
                    db.session.add(Incident(source_ip="192.0.2.20", alert_name="Integration-only " + ("cross-node observation" if index == 0 else "resolved observation"),
                        severity="HIGH" if index == 0 else "LOW", correlation_risk_score=72 if index == 0 else 20,
                        status="NEW" if index == 0 else "RESOLVED", verdict="UNDETERMINED", nodes_involved=nodes,
                        attack_types=["ISOLATED_TEST_ONLY"], triggered_rules=["ISOLATED_TEST_RULE"], detection_ids=[1, 2, 3],
                        multi_stage_attack=False, description="Synthetic database fixture for frontend integration only.",
                        event_time=now - timedelta(minutes=35), alert_time=now - timedelta(minutes=30), last_updated=now - timedelta(minutes=2)))
                db.session.commit()
                db.session.remove()
                db.engine.dispose()
            def fingerprint():
                result = {}
                connection = psycopg2.connect(host="127.0.0.1", port=port, user="soc_test", dbname=name)
                try:
                    connection.set_session(readonly=True)
                    with connection.cursor() as cursor:
                        for table in ["detections", "incidents"]:
                            cursor.execute(f'SELECT row_to_json(t)::text FROM "{table}" t ORDER BY id')
                            rows = [row[0] for row in cursor.fetchall()]
                            cursor.execute(f'SELECT last_value, is_called FROM "{table}_id_seq"')
                            result[table] = dict(count=len(rows), sha256=hashlib.sha256("\n".join(rows).encode()).hexdigest(), sequence=list(cursor.fetchone()))
                    connection.rollback()
                finally:
                    connection.close()
                return result
            report["before"] = fingerprint()
            environment = dict(os.environ, DB_HOST="127.0.0.1", DB_PORT=str(port), DB_NAME=name, DB_USER="soc_test", DB_PASSWORD="",
                NO_PROXY="127.0.0.1,localhost", PYTHONDONTWRITEBYTECODE="1", DASHBOARD_PROBE_TIMEOUT="0.2",
                DASHBOARD_FRONTEND_ORIGINS=f"http://127.0.0.1:{frontend}")
            for node, service in zip(nodes, ["auth", "network", "web"]):
                environment["DASHBOARD_" + node.upper() + "_HEALTH_URL"] = f"http://127.0.0.1:{ports[service]}/health"
            for variable in ["PGSERVICE", "PGSERVICEFILE", "PGHOSTADDR", "SOC_MIGRATION_DATABASE_URL", "PGOPTIONS"]:
                environment.pop(variable, None)
            services = Services(temporary, config, environment)
            for service in ["auth", "network", "web", "central"]:
                services.start(service)
            report["verified_services"] = services.verified
            print("Verified four real services on a separate PostgreSQL cluster; running frontend integration.", flush=True)
            test_env = dict(environment, SOC_FRONTEND_PORT=str(frontend), SOC_FRONTEND_CENTRAL_PORT=str(ports["central"]))
            result = subprocess.run([shutil.which("node"), str(ROOT / "frontend/node_modules/@playwright/test/cli.js"), "test", "--config", "tests/integration/playwright.config.js"],
                cwd=ROOT / "frontend", env=test_env, capture_output=True, text=True, creationflags=flags, timeout=240)
            output = result.stdout + result.stderr
            (artifacts / "browser.txt").write_text(output, encoding="utf-8")
            print(output[-7000:], flush=True)
            report["browser_exit_code"] = result.returncode
            report["after"] = fingerprint()
            report["rows_and_sequences_unchanged"] = report["before"] == report["after"]
            if not report["rows_and_sequences_unchanged"]:
                raise RuntimeError("Disposable database changed during dashboard reads")
            return result.returncode
        except Exception as error:
            report["failure_type"] = type(error).__name__
            print("Isolated integration stopped:", type(error).__name__, flush=True)
            return 1
        finally:
            if services:
                services.stop_all()
            report["services_stopped"] = True
            for log in temporary.glob("*.log"):
                shutil.copyfile(log, artifacts / log.name)
            if started:
                status = subprocess.run([binary("pg_ctl"), "-D", str(data), "status"], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, creationflags=flags)
                if status.returncode == 0:
                    subprocess.run([binary("pg_ctl"), "-D", str(data), "-w", "-m", "fast", "stop"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, creationflags=flags, timeout=90)
            report["temporary_cluster_stopped"] = True
            save()
            print("Report:", artifacts / "report.json", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
