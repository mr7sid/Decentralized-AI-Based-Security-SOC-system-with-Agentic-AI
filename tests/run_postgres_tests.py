"""Start a separate disposable PostgreSQL cluster and run the full test suite.

Never loads .env or connects to an installed/live server. Requires local
PostgreSQL binaries (PATH or SOC_TEST_POSTGRES_BIN). No packages are installed.
"""

import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from uuid import uuid4


def main():
    binary_dir = os.environ.get("SOC_TEST_POSTGRES_BIN")
    initdb = str(Path(binary_dir) / "initdb.exe") if binary_dir else shutil.which("initdb")
    pg_ctl = str(Path(binary_dir) / "pg_ctl.exe") if binary_dir else shutil.which("pg_ctl")
    if not initdb or not pg_ctl:
        raise SystemExit("PostgreSQL binaries unavailable; PostgreSQL verification was NOT run.")
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="soc-phase5-pg-") as temporary:
        # Both PostgreSQL's data directory and recursive cleanup stay within
        # this newly created, resolved task-specific temporary directory.
        temp_root = Path(temporary).resolve()
        data = (temp_root / "data").resolve()
        assert data.parent == temp_root and temp_root.name.startswith("soc-phase5-pg-")
        log = temp_root / "postgres.log"
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        def run(args, **options):
            return subprocess.run(args, check=True, creationflags=flags, **options)
        print("Initializing a fresh temporary PostgreSQL cluster.", flush=True)
        run([initdb, "-D", str(data), "-U", "soc_test", "-A", "trust", "--no-locale", "-E", "UTF8"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        started = False
        try:
            run([pg_ctl, "-D", str(data), "-l", str(log), "-o",
                 f"-h 127.0.0.1 -p {port} -F", "-w", "start"],
                stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, timeout=90)
            started = True
            import psycopg2
            name = "soc_phase5_test_" + uuid4().hex
            connection = psycopg2.connect(host="127.0.0.1", port=port, user="soc_test", dbname="postgres")
            connection.autocommit = True
            try:
                with connection.cursor() as cursor:
                    cursor.execute('CREATE DATABASE "' + name + '"')
            finally:
                connection.close()
            environment = dict(os.environ, SOC_TEST_POSTGRES_URL=f"postgresql://soc_test@127.0.0.1:{port}/{name}")
            print("Running full suite against isolated SQLite and temporary PostgreSQL.", flush=True)
            result = subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-q"],
                                    cwd=root, env=environment, creationflags=flags,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            print(result.stdout, flush=True)
            return result.returncode
        except subprocess.CalledProcessError as error:
            print(error.stdout or "PostgreSQL process failed.", file=sys.stderr)
            if log.exists():
                print(log.read_text(errors="replace")[-6000:], file=sys.stderr)
            raise
        finally:
            if started:
                print("Stopping only the temporary PostgreSQL cluster.", flush=True)
                run([pg_ctl, "-D", str(data), "-w", "-m", "fast", "stop"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, timeout=90)


if __name__ == "__main__":
    raise SystemExit(main())
