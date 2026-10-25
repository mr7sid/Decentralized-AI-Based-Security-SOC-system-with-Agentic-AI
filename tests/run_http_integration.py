"""Phase 7 real HTTP integration followed by the full isolated regression suite.

Creates a separate temporary PostgreSQL cluster. Never loads .env, connects to
the installed cluster, launches a collector, or changes enforcement settings.
Only its own child services and temporary cluster are stopped/removed.
"""

import importlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]


def free_port(excluded):
    while True:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        if port not in excluded:
            excluded.add(port)
            return port


class Services:
    def __init__(self, temporary, config, environment):
        self.temporary, self.config, self.environment = temporary, config, environment
        self.processes, self.logs, self.verified = {}, {}, {}
        self.flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0

    def start(self, name):
        import requests
        log = open(self.temporary / f"{name}.log", "ab")
        manifest = self.temporary / f"{name}.json"
        # Windows venv launchers spawn a second Python process. Its manifest PID
        # need not equal Popen.pid; remove stale manifests before every launch.
        manifest.unlink(missing_ok=True)
        process = subprocess.Popen([
            sys.executable, "-B", "-u", str(ROOT / "tests/http_service.py"), name,
            str(self.config["ports"][name]), str(self.config["ports"]["central"]), str(manifest),
        ], cwd=ROOT, env=self.environment, stdout=log, stderr=subprocess.STDOUT, creationflags=self.flags)
        self.processes[name], self.logs[name] = process, log
        deadline = time.monotonic() + 45
        client = requests.Session()
        client.trust_env = False
        try:
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"{name} integration service exited during startup.")
                if manifest.exists():
                    try:
                        record = json.loads(manifest.read_text())
                    except (OSError, json.JSONDecodeError):
                        record = {}
                    if record.get("service") == name:
                        assert record["host"] == "127.0.0.1"
                        assert record["port"] == self.config["ports"][name]
                        assert record["database"] == self.config["database"]
                        assert record["database_port"] == self.config["db_port"]
                        if name != "central":
                            assert record["forwarding_url"] == f"http://127.0.0.1:{self.config['ports']['central']}/api/detections"
                        try:
                            response = client.get(f"http://127.0.0.1:{self.config['ports'][name]}/health", timeout=.5)
                            if response.status_code == 200:
                                self.verified[name] = record
                                return
                        except requests.RequestException:
                            pass
                time.sleep(.1)
            raise RuntimeError(f"{name} integration service startup timed out.")
        finally:
            client.close()

    def stop(self, name):
        process = self.processes.pop(name, None)
        if process is not None and process.poll() is None:
            if os.name == "nt":
                # Include the venv launcher's child interpreter, not just its
                # wrapper. Only this fixture's recorded process tree is stopped.
                subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                               check=True, stdout=subprocess.DEVNULL,
                               stderr=subprocess.STDOUT, creationflags=self.flags)
            else:
                process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
        log = self.logs.pop(name, None)
        if log is not None:
            log.close()

    def stop_all(self):
        for name in ["auth", "network", "web", "central"]:
            self.stop(name)


def main():
    binary_dir = os.environ.get("SOC_TEST_POSTGRES_BIN")
    def binary(name):
        value = str(Path(binary_dir) / (name + ".exe")) if binary_dir else shutil.which(name)
        if not value:
            raise RuntimeError("Required local PostgreSQL binary unavailable: " + name)
        return value
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    identifier = uuid4().hex
    artifacts = ROOT / "logs" / ("phase7_" + identifier)
    artifacts.mkdir(parents=True, exist_ok=False)
    report = dict(integration_database="soc_phase7_" + identifier, production_database_used=False,
                  collectors_started=False, enforcement_enabled=False, services_stopped=False)
    def save():
        (artifacts / "report.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    save()
    services = None
    started = False
    with tempfile.TemporaryDirectory(prefix="soc-phase7-") as temporary:
        temporary = Path(temporary).resolve()
        data = (temporary / "data").resolve()
        assert data.parent == temporary and temporary.name.startswith("soc-phase7-")
        excluded = {5432, 5000, 5002, 5003, 5004}
        db_port = free_port(excluded)
        ports = {name: free_port(excluded) for name in ["central", "auth", "network", "web"]}
        report.update(database_port=db_port, service_ports=ports)
        save()
        try:
            print("Initializing a separate PostgreSQL integration cluster.", flush=True)
            subprocess.run([binary("initdb"), "-D", str(data), "-U", "soc_test", "-A", "trust",
                            "--no-locale", "-E", "UTF8"], check=True, capture_output=True, creationflags=flags)
            subprocess.run([binary("pg_ctl"), "-D", str(data), "-l", str(temporary / "postgres.log"),
                            "-o", f"-h 127.0.0.1 -p {db_port} -F", "-w", "start"],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
                           timeout=90, creationflags=flags)
            started = True
            import psycopg2
            admin = psycopg2.connect(host="127.0.0.1", port=db_port, user="soc_test", dbname="postgres")
            admin.autocommit = True
            regression_name = "soc_phase5_test_" + identifier
            try:
                with admin.cursor() as cursor:
                    cursor.execute('CREATE DATABASE "' + report["integration_database"] + '"')
                    cursor.execute('CREATE DATABASE "' + regression_name + '"')
            finally:
                admin.close()
            # Schema initialization is allowed only in this brand-new test DB.
            from flask import Flask
            from database.db import db
            import database.models
            fixture = Flask("fresh_phase7_schema")
            fixture.config["SQLALCHEMY_DATABASE_URI"] = f"postgresql://soc_test@127.0.0.1:{db_port}/{report['integration_database']}"
            assert report["integration_database"].startswith("soc_phase7_") and db_port != 5432
            db.init_app(fixture)
            with fixture.app_context():
                db.create_all()
                db.session.remove()
                db.engine.dispose()
            config = dict(database=report["integration_database"], db_port=db_port, ports=ports)
            config_file = temporary / "integration.json"
            config_file.write_text(json.dumps(config), encoding="utf-8")
            environment = dict(os.environ, DB_USER="soc_test", DB_PASSWORD="", DB_HOST="127.0.0.1",
                               DB_PORT=str(db_port), DB_NAME=report["integration_database"],
                               NO_PROXY="127.0.0.1,localhost", PYTHONDONTWRITEBYTECODE="1")
            for variable in ["PGSERVICE", "PGSERVICEFILE", "PGHOSTADDR", "SOC_MIGRATION_DATABASE_URL", "PGOPTIONS"]:
                environment.pop(variable, None)
            services = Services(temporary, config, environment)
            for name in ["central", "auth", "network", "web"]:
                services.start(name)
            report["verified_service_configuration"] = services.verified
            save()
            print("All four real HTTP services verified against the isolated database.", flush=True)
            os.environ["SOC_PHASE7_CONFIG"] = str(config_file)
            try:
                module = importlib.import_module("test_http_integration")
                module.RealHTTPTests.harness = services
                suite = unittest.defaultTestLoader.loadTestsFromTestCase(module.RealHTTPTests)
                result = unittest.TextTestRunner(verbosity=2).run(suite)
                report["http_tests"] = dict(run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
                                             skipped=len(result.skipped), scenarios=module.RealHTTPTests.results)
            finally:
                os.environ.pop("SOC_PHASE7_CONFIG", None)
                services.stop_all()
                report["services_stopped"] = True
                save()
            with psycopg2.connect(host="127.0.0.1", port=db_port, user="soc_test", dbname=config["database"]) as connection:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT node,count(*) FROM detections GROUP BY node ORDER BY node")
                    report["database_detections_by_node"] = dict(cursor.fetchall())
                    cursor.execute("SELECT severity,count(*) FROM incidents GROUP BY severity ORDER BY severity")
                    report["database_incidents_by_severity"] = dict(cursor.fetchall())
            # The full suite follows HTTP testing with all HTTP services stopped.
            # HTTP-only cases are skipped here because they just ran above.
            env = dict(environment, SOC_TEST_POSTGRES_URL=f"postgresql://soc_test@127.0.0.1:{db_port}/{regression_name}")
            env.pop("SOC_PHASE7_CONFIG", None)
            print("HTTP services stopped. Running full regression suite in a separate isolated test database.", flush=True)
            regression = subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-q"],
                                        cwd=ROOT, env=env, capture_output=True, text=True, creationflags=flags, timeout=180)
            (artifacts / "regression.txt").write_text(regression.stdout + regression.stderr, encoding="utf-8")
            print((regression.stdout + regression.stderr)[-2500:], flush=True)
            report["regression_exit_code"] = regression.returncode
            save()
            return 0 if result.wasSuccessful() and regression.returncode == 0 else 1
        except Exception as error:
            report["failure_type"] = type(error).__name__
            report["failure_detail"] = str(error)
            report["status"] = "stopped; inspect only isolated fixture artifacts"
            save()
            print("Integration runner stopped:", type(error).__name__, str(error), flush=True)
            return 1
        finally:
            if services is not None:
                services.stop_all()
                report["services_stopped"] = True
            for log in temporary.glob("*.log"):
                shutil.copyfile(log, artifacts / log.name)
            if started:
                subprocess.run([binary("pg_ctl"), "-D", str(data), "-w", "-m", "fast", "stop"],
                               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
                               creationflags=flags, timeout=90)
            report["temporary_cluster_stopped"] = True
            save()
            print("All test services and temporary PostgreSQL stopped. Report:", artifacts / "report.json", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
