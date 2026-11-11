"""Full isolated HTTP + LangGraph + PostgreSQL + browser simulation.

Optional INC-6 replay reads only logs/agent_source_before.json, captured by the
separately guarded read-only script. This runner never contacts the clone or
production cluster and never makes real Groq or remote enforcement requests.
"""
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

ROOT=Path(__file__).resolve().parents[1]; sys.path[:0]=[str(ROOT),str(ROOT/'tests')]
from run_http_integration import free_port

def main():
    flags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0
    identity=uuid4().hex
    directory=ROOT/'logs'/('agent_e2e_'+identity); directory.mkdir()
    report=dict(production_database_used=False,clone_database_connected=False,groq_calls_mocked=True,external_enforcement=False)
    def save(): (directory/'report.json').write_text(json.dumps(report,indent=2,default=str),encoding='utf-8')
    binary_dir=os.getenv('SOC_TEST_POSTGRES_BIN')
    def binary(name):
        value=str(Path(binary_dir)/(name+'.exe')) if binary_dir else shutil.which(name)
        if not value: raise RuntimeError('PostgreSQL binary missing: '+name)
        return value
    process=None; engine=None; admin_engine=None; pg_started=False; output=None
    with tempfile.TemporaryDirectory(prefix='soc-agent-e2e-') as location:
        temporary=Path(location).resolve(); data=temporary/'data'
        assert data.parent==temporary and temporary.name.startswith('soc-agent-e2e-')
        excluded={5432,5000,5002,5003,5004,5173,5183}
        port,central,frontend=[free_port(excluded) for _ in range(3)]
        name='soc_agent_test_'+identity
        report.update(database=name,database_port=port,central_port=central,frontend_port=frontend)
        try:
            subprocess.run([binary('initdb'),'-D',str(data),'-U','soc_test','-A','trust','--no-locale','-E','UTF8'],check=True,capture_output=True,creationflags=flags)
            pg_started=True
            subprocess.run([binary('pg_ctl'),'-D',str(data),'-l',str(temporary/'postgres.log'),'-o',f'-h 127.0.0.1 -p {port} -F','-w','start'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT,creationflags=flags,timeout=90)
            import psycopg2
            admin=psycopg2.connect(host='127.0.0.1',port=port,user='soc_test',dbname='postgres'); admin.autocommit=True
            try:
                with admin.cursor() as c: c.execute('CREATE DATABASE "'+name+'"')
            finally: admin.close()
            from flask import Flask
            from sqlalchemy import create_engine,select,insert,update,text,func
            from sqlalchemy.engine import URL
            from werkzeug.security import generate_password_hash
            from database.db import db
            from database.models import Detection,Incident
            from database.migrate_agent import upgrade
            from backend.agent.storage import transaction,stamp,require_runtime_permissions,approvals,executions,jobs,blocks
            from backend.agent.config import load_settings
            from backend.agent.worker import run_once
            from backend.agent.service import bind
            from backend.agent.tools import fingerprint
            from test_agent import assessment
            admin_url=f'postgresql://soc_test@127.0.0.1:{port}/{name}'
            app=Flask('agent_e2e_seed'); app.config['SQLALCHEMY_DATABASE_URI']=admin_url; db.init_app(app)
            with app.app_context():
                db.create_all(); admin_engine=db.engine
                with transaction(admin_engine) as c:
                    upgrade(c); upgrade(c)
                    now=stamp()
                    for number,node in enumerate(['authentication_node','network_node','web_node'],900001):
                        c.execute(insert(Detection.__table__).values(id=number,node=node,source_ip='8.8.8.8',prediction=1,attack_type='Isolated E2E test',ml_confidence=.8,risk_score=72,triggered_rules=['CONTROLLED_TEST_ONLY'],timestamp=now))
                    c.execute(insert(Incident.__table__).values(id=900001,source_ip='8.8.8.8',alert_name='Controlled end-to-end simulation',severity='HIGH',correlation_risk_score=72,status='NEW',verdict='UNDETERMINED',nodes_involved=['authentication_node','network_node','web_node'],attack_types=['CONTROLLED_TEST_ONLY'],triggered_rules=['CONTROLLED_TEST_ONLY'],detection_ids=[900001,900002,900003],multi_stage_attack=False,event_time=now,alert_time=now,last_updated=now))
                    private=ROOT/'logs/agent_source_before.json'
                    snapshot=json.loads(private.read_text(encoding='utf-8')) if private.exists() else {}
                    incident=snapshot.get('incident_6')
                    if incident:
                        def dates(row,fields):
                            from datetime import datetime
                            return {k:datetime.fromisoformat(v.replace('Z','+00:00')) if k in fields and v else v for k,v in row.items()}
                        for row in snapshot['linked_detections']:
                            c.execute(insert(Detection.__table__).values(**dates(row,{'timestamp'})))
                        c.execute(insert(Incident.__table__).values(**dates(incident,{'event_time','alert_time','last_updated'})))
                    report['incident_6_replayed']=bool(incident)
                    role='agent_runtime_'+identity[:12]
                    c.execute(text(f'CREATE ROLE "{role}" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT'))
                    c.execute(text(f'GRANT USAGE ON SCHEMA public TO "{role}"'))
                    for table in ['detections','incidents']: c.execute(text(f'GRANT SELECT ON "{table}" TO "{role}"'))
                    from backend.agent.storage import metadata
                    for table in metadata.tables:
                        privileges='SELECT,INSERT' if table=='agent_audit' else 'SELECT,INSERT,UPDATE'
                        c.execute(text(f'GRANT {privileges} ON "{table}" TO "{role}"'))
                runtime_url=f'postgresql://{role}@127.0.0.1:{port}/{name}'
                engine=create_engine(runtime_url,connect_args={'connect_timeout':3})
                with transaction(engine) as c: require_runtime_permissions(c)
                try:
                    with transaction(engine) as c: c.execute(text('UPDATE incidents SET status=status WHERE id=900001'))
                except Exception: report['runtime_soc_writes_denied']=True
                else: raise RuntimeError('Runtime role unexpectedly has source write privileges.')
                def source_digest():
                    with transaction(admin_engine,readonly=True) as c:
                        return {table:hashlib.sha256('\n'.join(c.execute(text(f'SELECT to_jsonb(t)::text FROM "{table}" t ORDER BY id')).scalars()).encode()).hexdigest() for table in ['detections','incidents']}
                before=source_digest()
                secret=secrets.token_urlsafe(48); password=secrets.token_urlsafe(24)
                asset=dict(adapter='simulation',authorized=True,event_source='isolated_e2e_source',dedicated_ips=['8.8.8.8/32'],allowlist=[],shared_ips=[])
                environment=dict(os.environ,DB_HOST='127.0.0.1',DB_PORT=str(port),DB_NAME=name,DB_USER='soc_test',DB_PASSWORD='',
                    AGENT_ENABLED='1',SOC_AGENT_DATABASE_URL=runtime_url,AGENT_SESSION_SECRET=secret,AGENT_ASSETS_JSON=json.dumps({'simulation-site':asset}),
                    AGENT_USERS_JSON=json.dumps({'e2e-analyst':dict(password_hash=generate_password_hash(password),roles=['admin'],assets=['simulation-site'])}),
                    AGENT_ALLOW_GROQ_EVIDENCE='0',GROQ_API_KEY='',AGENT_AUTO_INVESTIGATE='0',DASHBOARD_FRONTEND_ORIGINS=f'http://127.0.0.1:{frontend}',NO_PROXY='127.0.0.1,localhost')
                for node in ['AUTHENTICATION_NODE','NETWORK_NODE','WEB_NODE']: environment['DASHBOARD_'+node+'_HEALTH_URL']=''
                # Avoid inherited libpq options overriding our isolated connection/session policy.
                for key in ['PGOPTIONS','PGSERVICE','PGSERVICEFILE','PGHOSTADDR']: environment.pop(key,None)
                from unittest.mock import patch
                with patch.dict(os.environ,environment): config=load_settings()
                with transaction(engine) as c:
                    ids=[900001,900002,900003]+([r['id'] for r in snapshot.get('linked_detections',[])] if incident else [])
                    bind(c,'simulation-site',ids,'e2e-fixture',config)
                output=open(directory/'central.log','wb'); manifest=temporary/'service.json'
                process=subprocess.Popen([sys.executable,'-B','-u',str(ROOT/'tests/agent_http_service.py'),str(central),str(manifest)],cwd=ROOT,env=environment,stdout=output,stderr=subprocess.STDOUT,creationflags=flags)
                import requests
                client=requests.Session(); client.trust_env=False
                base=f'http://127.0.0.1:{central}/api/agent'
                deadline=time.monotonic()+45
                while time.monotonic()<deadline:
                    if process.poll() is not None: raise RuntimeError('Agent HTTP service exited.')
                    try:
                        if manifest.exists() and client.get(base+'/status',timeout=.5).json()['data']['enabled']: break
                    except (requests.RequestException,KeyError,ValueError): pass
                    time.sleep(.1)
                else: raise RuntimeError('Agent HTTP readiness timed out.')
                def post(path,body,expected=200):
                    response=client.post(base+path,json=body,timeout=8)
                    if response.status_code!=expected: raise RuntimeError('Unexpected isolated HTTP status '+str(response.status_code)+' for '+path)
                    return response.json()['data']
                response=client.post(base+'/investigations',json={},timeout=5); assert response.status_code==401
                login=client.post(base+'/session',json=dict(username='e2e-analyst',password=password),headers={'X-Agent-Client':'dashboard'},timeout=5)
                assert login.status_code==200; client.headers['X-CSRF-Token']=login.json()['data']['csrf_token']
                job=post('/investigations',dict(incident_id=900001,asset_id='simulation-site'),202)
                assert post('/investigations',dict(incident_id=900001,asset_id='simulation-site'),202)['id']==job['id']
                assert run_once(engine,config,assessment)
                listed=client.get(base+'/approvals',timeout=5).json()['data']['items']; proposal=listed[0]
                post('/approvals/'+proposal['id']+'/approve',dict(reason='Reviewed isolated synthetic evidence.'))
                first=post('/approvals/'+proposal['id']+'/execute',{})
                second=post('/approvals/'+proposal['id']+'/execute',{})
                assert first['id']==second['id'] and first['status']=='SIMULATED' and first['detail']['enforced'] is False
                report['real_http_simulation']=dict(passed=True,idempotent_receipt=True,simulated=True,real_enforcement=False)
                if incident:
                    captured=post('/investigations',dict(incident_id=6,asset_id='simulation-site'),202)
                    def observational(state,config): return assessment(state,config)|{'recommended_action':'ALERT'}
                    assert run_once(engine,config,observational)
                    detail=client.get(base+'/investigations/'+captured['id'],timeout=5).json()['data']
                    assert detail['decision']['action']=='ALERT'
                    assert {r['id'] for r in detail['investigation']['state']['evidence']}==set(incident['detection_ids'])
                    report['incident_6_verification']=dict(passed=True,linked_detections=len(detail['investigation']['state']['evidence']),action='ALERT',model='mocked; no external disclosure')
                browser_env=dict(environment,SOC_FRONTEND_PORT=str(frontend),SOC_FRONTEND_CENTRAL_PORT=str(central),SOC_AGENT_TEST_PASSWORD=password)
                result=subprocess.run([shutil.which('node'),str(ROOT/'frontend/node_modules/@playwright/test/cli.js'),'test','--config','tests/integration/agent.playwright.config.js'],cwd=ROOT/'frontend',env=browser_env,capture_output=True,text=True,creationflags=flags,timeout=180)
                (directory/'browser.txt').write_text(result.stdout+result.stderr,encoding='utf-8'); print((result.stdout+result.stderr)[-6000:],flush=True)
                report['browser_exit_code']=result.returncode
                report['source_records_unchanged']=before==source_digest()
                assert report['source_records_unchanged']
                with transaction(engine,readonly=True) as c:
                    report['real_blocks_created']=c.execute(select(func.count()).select_from(blocks).where(blocks.c.status=='ACTIVE')).scalar()
                    report['execution_count']=c.execute(select(func.count()).select_from(executions)).scalar()
                return result.returncode
        except Exception as error:
            report['failure_type']=type(error).__name__; report['failure_detail']=str(error)
            print('Isolated agent E2E failed:',type(error).__name__,str(error),flush=True); return 1
        finally:
            if process and process.poll() is None:
                if os.name=='nt': subprocess.run(['taskkill','/PID',str(process.pid),'/T','/F'],stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT,creationflags=flags)
                else: process.terminate()
                process.wait(timeout=15)
            if output: output.close()
            if engine: engine.dispose()
            if admin_engine: admin_engine.dispose()
            if pg_started:
                status=subprocess.run([binary('pg_ctl'),'-D',str(data),'status'],stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT,creationflags=flags)
                if status.returncode==0: subprocess.run([binary('pg_ctl'),'-D',str(data),'-w','-m','fast','stop'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT,creationflags=flags,timeout=90)
            report['services_stopped']=True; save(); print('Agent E2E report:',directory/'report.json',flush=True)
if __name__=='__main__': raise SystemExit(main())
