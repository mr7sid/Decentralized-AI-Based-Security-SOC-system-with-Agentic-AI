"""Complete regression using fresh private schemas in the approved clone only.

No original database connection and no test fixtures in the public schema.
The historical archive-restore test is explicitly excluded: it creates another
database, which is outside the current authorization. HTTP-only tests need the
separate service integration runner.
"""
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'tests'),str(ROOT/'logs'/'agent_dependencies')]


def source_snapshot(engine):
    from sqlalchemy import text
    result={}
    with engine.connect() as c, c.begin():
        c.execute(text('SET TRANSACTION READ ONLY'))
        # Full historical JSON includes ingestion receipts; allow a bounded read
        # budget for the larger clone, separate from application query limits.
        c.execute(text('SET LOCAL statement_timeout = 30000'))
        for name in ('detections','incidents'):
            rows=c.execute(text('SELECT to_jsonb(t)::text FROM public.'+name+' t ORDER BY id')).scalars().all()
            sequence=list(c.execute(text('SELECT last_value,is_called FROM public.'+name+'_id_seq')).one())
            result[name]={'count':len(rows),'sha256':hashlib.sha256('\n'.join(rows).encode()).hexdigest(),'sequence':sequence}
    return result


def main():
    from dotenv import dotenv_values
    from sqlalchemy import create_engine,URL
    from backend.agent.storage import CLONE
    from backend.testing.safety import clone_target
    v=dotenv_values(ROOT/'.env')
    url=URL.create('postgresql',username=v.get('DB_USER'),password=v.get('DB_PASSWORD'),host='127.0.0.1',port=5432,database=CLONE)
    clone_target(url)
    engine=create_engine(url,connect_args={'connect_timeout':3})
    before=source_snapshot(engine)
    os.environ['SOC_TEST_POSTGRES_URL']=url.render_as_string(hide_password=False)
    os.environ['SOC_TEST_CLONE_SCHEMAS']='1'
    os.environ['AGENT_ENABLED']='0'
    for key in ('SOC_AGENT_DATABASE_URL','AGENT_ASSETS_JSON','AGENT_USERS_JSON','AGENT_AUTO_INVESTIGATE','GROQ_API_KEY','PGOPTIONS'):
        os.environ.pop(key,None)
    suite=unittest.defaultTestLoader.discover(str(ROOT/'tests'))
    def leaves(s):
        for test in s:
            if isinstance(test,unittest.TestSuite): yield from leaves(test)
            else: yield test
    for case in leaves(suite):
        if case._testMethodName=='test_backup_archive_restores_legacy_rows_and_sequence_in_separate_database':
            method=getattr(type(case),case._testMethodName)
            method.__unittest_skip__=True
            method.__unittest_skip_why__='Current authorization permits only the named clone; this test creates a second database.'
    try:
        result=unittest.TextTestRunner(verbosity=1).run(suite)
        after=source_snapshot(engine)
        report={'database':CLONE,'before':before,'after':after,'source_unchanged':before==after,
                'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}
        (ROOT/'logs'/'clone_regression_report.json').write_text(json.dumps(report,indent=2))
        print(json.dumps({k:report[k] for k in ('database','tests','failures','errors','skipped','source_unchanged')}),flush=True)
        return 0 if result.wasSuccessful() and before==after else 1
    finally: engine.dispose()

if __name__=='__main__': raise SystemExit(main())
