"""Run a real SOC app in an integration-only, guarded subprocess."""

import importlib
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main():
    service, port, central_port, manifest = sys.argv[1:]
    port, central_port = int(port), int(central_port)
    database = os.environ["DB_NAME"]
    if (not database.startswith("soc_phase7_") or database == "fyp_soc"
            or os.environ["DB_HOST"] != "127.0.0.1" or int(os.environ["DB_PORT"]) == 5432):
        raise SystemExit("Unsafe integration database configuration; stopped before app import.")
    module = "backend.app" if service == "central" else f"backend.nodes.{service}.app"
    with patch("dotenv.load_dotenv"):
        imported = importlib.import_module(module)
    configuration = dict(service=service, host="127.0.0.1", port=port,
                         database=database, database_port=int(os.environ["DB_PORT"]), pid=os.getpid())
    if service == "central":
        from sqlalchemy.engine import make_url
        url = make_url(imported.app.config["SQLALCHEMY_DATABASE_URI"])
        if (url.host, url.port, url.database) != ("127.0.0.1", int(os.environ["DB_PORT"]), database):
            raise SystemExit("Central application target does not match isolated fixture.")
    else:
        client = importlib.import_module(f"backend.nodes.{service}.soc_client")
        client.SOC_DETECTIONS_URL = f"http://127.0.0.1:{central_port}/api/detections"
        configuration["forwarding_url"] = client.SOC_DETECTIONS_URL
    Path(manifest).write_text(json.dumps(configuration), encoding="utf-8")
    # No debug server, reloader, packet capture, test-only endpoints or enforcement.
    from werkzeug.serving import make_server
    server = make_server("127.0.0.1", port, imported.app, threaded=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
