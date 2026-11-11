"""Guarded real Flask process for agent E2E tests; no dotenv, collectors or LLM."""
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT))
def main():
    port,manifest=int(sys.argv[1]),Path(sys.argv[2])
    if not os.environ['DB_NAME'].startswith('soc_agent_test_') or os.environ['DB_HOST']!='127.0.0.1' or os.environ['DB_PORT']=='5432':
        raise SystemExit('Unsafe agent E2E target.')
    with patch('dotenv.load_dotenv'):
        from backend.app import app
    from database.db import db
    with app.app_context():
        assert db.engine.url.database==os.environ['DB_NAME']
        assert app.extensions['agent_engine'].url.database==os.environ['DB_NAME']
    manifest.write_text(json.dumps(dict(pid=os.getpid(),port=port,database=os.environ['DB_NAME'],database_port=int(os.environ['DB_PORT']))),encoding='utf-8')
    from werkzeug.serving import make_server
    make_server('127.0.0.1',port,app,threaded=True).serve_forever()
if __name__=='__main__': main()
