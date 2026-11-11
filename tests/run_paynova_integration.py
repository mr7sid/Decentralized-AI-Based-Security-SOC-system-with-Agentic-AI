"""Real PayNova + nodes + Groq + React on private schemas in the approved clone.

Never selects fyp_soc. Existing PayNova SQLite is not opened. No packet capture.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time
from uuid import uuid4

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'tests'),str(ROOT/'logs'/'agent_dependencies')]


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--live-groq',action='store_true',required=True);args=parser.parse_args()
    from dotenv import dotenv_values
    from sqlalchemy import create_engine,URL,text
    from werkzeug.security import generate_password_hash
    from database.db import db
    import database.models
    from backend.agent.storage import metadata,CLONE
    from backend.testing.safety import clone_target
    from run_clone_regression import source_snapshot
    from run_complete_integration import ports
    import requests
    import urllib3
    values=dotenv_values(ROOT/'.env')
    if values.get('AGENT_ALLOW_GROQ_EVIDENCE')!='1' or not values.get('GROQ_API_KEY'):
        raise SystemExit('Real Groq evidence transfer must already be enabled; no mocked fallback exists.')
    url=URL.create('postgresql',username=values.get('DB_USER'),password=values.get('DB_PASSWORD'),host='127.0.0.1',port=5432,database=CLONE)
    clone_target(url);runtime=clone_target(values['SOC_AGENT_DATABASE_URL'])
    admin=create_engine(url,connect_args={'connect_timeout':3});before=source_snapshot(admin)
    identity=uuid4().hex;schema='soc_demo_'+identity;profile='paynova-'+identity[:12]
    directory=ROOT/'logs'/('paynova_integration_'+identity);directory.mkdir()
    report=dict(database=CLONE,schema=schema,original_database_used=False,groq_mocked=False,firewall_changes=False)
    base,front=ports()
    while True:
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));payport=sock.getsockname()[1]
        if payport not in {base,base+2,base+3,base+4,front}:break
    password=secrets.token_urlsafe(24)
    asset=dict(authorized=True,adapter='paynova',local_demo=True,demo_client_ip='127.0.0.2',dedicated_ips=['127.0.0.2/32'],
        allowlist=['127.0.0.1/32'],shared_ips=[],event_source='controlled-paynova-http',ingestion_key=secrets.token_urlsafe(48),
        enforcement_key=secrets.token_urlsafe(48),probe_port=payport)
    env=dict(os.environ,AGENT_USERS_JSON=json.dumps({'integration-analyst':dict(password_hash=generate_password_hash(password),roles=['admin'],assets=['paynova']),
        'paynova-viewer':dict(password_hash=generate_password_hash(password),roles=['investigator'],assets=['paynova'])}),
        AGENT_ASSETS_JSON=json.dumps({'paynova':asset}),AGENT_SESSION_SECRET=secrets.token_urlsafe(64),
        PYTHONPATH=str(ROOT/'logs'/'agent_dependencies')+os.pathsep+str(ROOT),AGENT_AUTO_INVESTIGATE='0',AGENT_ALLOW_GROQ_EVIDENCE='1',
        GROQ_API_KEY=values['GROQ_API_KEY'],GROQ_MODEL=values.get('GROQ_MODEL','openai/gpt-oss-20b'),
        PAYNOVA_SOC_ENABLED='1',PAYNOVA_SOC_URL=f'http://127.0.0.1:{base}',PAYNOVA_ASSET_ID='paynova',
        PAYNOVA_ENFORCEMENT_KEY=asset['enforcement_key'],PAYNOVA_INGESTION_KEY=asset['ingestion_key'],PAYNOVA_EVENT_SOURCE=asset['event_source'],
        PAYNOVA_RUN_ID=str(uuid4()),PAYNOVA_TRUSTED_PROXIES='',PAYNOVA_DATABASE_URI='sqlite:///'+str(directory/'paynova-test.db').replace('\\','/'),
        AUTH_NODE_URL=f'http://127.0.0.1:{base+2}/api/auth-event',WEB_NODE_URL=f'http://127.0.0.1:{base+3}/api/web-event',
        SECRET_KEY=secrets.token_urlsafe(48),PYTHONDONTWRITEBYTECODE='1')
    private=None;pay=None;created=False;paylog=None
    def stack(action):
        command=['powershell.exe','-NoProfile','-ExecutionPolicy','Bypass','-File',str(ROOT/('start_full_soc.ps1' if action=='start' else 'stop_full_soc.ps1')),'-Profile',profile]
        if action=='start':command+=['-BasePort',str(base),'-FrontendPort',str(front),'-Schema',schema,'-ManualOnly']
        with (directory/(action+'.txt')).open('ab') as output:
            code=subprocess.run(command,env=env,cwd=ROOT,stdout=output,stderr=subprocess.STDOUT,timeout=150,creationflags=subprocess.CREATE_NO_WINDOW).returncode
        if code:raise RuntimeError('Managed '+action+' failed.')
    def start_pay():
        nonlocal pay,paylog
        paylog=(directory/'paynova.txt').open('ab')
        code="import sys;sys.path.insert(0,r'D:\\PayNova');from app import app;from werkzeug.serving import run_simple;run_simple('127.0.0.1',"+str(payport)+",app,use_reloader=False,threaded=True)"
        pay=subprocess.Popen([str(ROOT/'venv/Scripts/python.exe'),'-B','-u','-c',code],cwd='D:\\PayNova',env=env,
            stdout=paylog,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
        for _ in range(60):
            if pay.poll() is not None:raise RuntimeError('PayNova startup failed.')
            try:
                if client.get(f'http://127.0.0.1:{payport}/login',timeout=5).status_code==200:return
            except requests.RequestException:pass
            time.sleep(.5)
        raise RuntimeError('PayNova did not become ready.')
    def stop_pay():
        if pay and pay.poll() is None:pay.terminate();pay.wait(timeout=10)
        if paylog:paylog.close()
    def browser(phase,approval,receipt=None):
        benv=dict(env,SOC_FRONTEND_PORT=str(front),SOC_AGENT_TEST_PASSWORD=password,SOC_BLOCK_PHASE='paynova-'+phase,
            SOC_BLOCK_APPROVAL_ID=approval['id'],SOC_BLOCK_INCIDENT_ID=str(approval['incident_id']),SOC_BLOCK_JOB_ID=approval['investigation_id'],
            SOC_PAYNOVA_PORT=str(payport),SOC_PAYNOVA_EXECUTION_ID=receipt['id'] if receipt else '')
        with (directory/'browser.txt').open('ab') as output:
            result=subprocess.run(['cmd.exe','/d','/c','npx.cmd','playwright','test','--config','tests/integration/paynova.playwright.config.js','--grep',phase],
                cwd=ROOT/'frontend',env=benv,stdout=output,stderr=subprocess.STDOUT,timeout=180,creationflags=subprocess.CREATE_NO_WINDOW)
        report.setdefault('browser',[]).append(dict(phase=phase,exit_code=result.returncode))
        if result.returncode:raise RuntimeError('Actual PayNova dashboard '+phase+' failed.')
    client=requests.Session();client.trust_env=False
    def api(method,path,data=None):
        r=client.request(method,f'http://127.0.0.1:{base}'+path,json=data,timeout=20)
        if not r.ok:raise RuntimeError('SOC API HTTP '+str(r.status_code))
        return r.json()['data']
    try:
        with admin.begin() as c:c.execute(text('CREATE SCHEMA "'+schema+'"'));created=True
        private=create_engine(url,connect_args={'options':'-csearch_path='+schema,'connect_timeout':3})
        with private.begin() as c:
            db.metadata.create_all(c);metadata.create_all(c);role=c.dialect.identifier_preparer.quote(runtime.username)
            c.execute(text('GRANT USAGE ON SCHEMA "'+schema+'" TO '+role))
            for table in ('detections','incidents'):c.execute(text('GRANT SELECT ON "'+schema+'".'+table+' TO '+role))
            for table in metadata.tables:c.execute(text('GRANT '+('SELECT,INSERT' if table=='agent_audit' else 'SELECT,INSERT,UPDATE')+' ON "'+schema+'".'+table+' TO '+role))
        stack('start');start_pay()
        with urllib3.PoolManager(source_address=('127.0.0.2',0),retries=False,timeout=10) as attacker:
            origin=f'http://127.0.0.1:{payport}'
            response=attacker.request('GET',origin+'/login');assert response.status==200
            report['before_block_http']=response.status;report['test_client_socket_ip']='127.0.0.2'
            from urllib.parse import urlencode
            for number in range(6):
                response=attacker.request('POST',origin+'/login',body=urlencode(dict(email='controlled-test@example.invalid',password='intentional-wrong-password')),
                    headers={'Content-Type':'application/x-www-form-urlencoded'},redirect=False)
                assert response.status==200
                response=attacker.request('GET',origin+'/login?'+urlencode(dict(q="' UNION SELECT password FROM users --")),redirect=False)
                assert response.status==200
        with private.connect() as c:
            report['detection_nodes']=dict(c.execute(text('SELECT node,count(*) FROM detections WHERE source_ip=:ip GROUP BY node'),{'ip':'127.0.0.2'}).all())
            ids=c.execute(text("SELECT id FROM incidents WHERE source_ip='127.0.0.2' ORDER BY id DESC")).scalars().all()
            assert ids and len(report['detection_nodes'])>=2
            report['incident_id']=ids[0]
        login=client.post(f'http://127.0.0.1:{base}/api/agent/session',json=dict(username='integration-analyst',password=password),headers={'X-Agent-Client':'dashboard'},timeout=10)
        assert login.status_code==200;client.headers['X-CSRF-Token']=login.json()['data']['csrf_token']
        queued=api('POST','/api/agent/investigations',dict(incident_id=ids[0],asset_id='paynova'))
        jobid=queued['id'];detail=None
        for _ in range(90):
            detail=api('GET','/api/agent/investigations/'+jobid)
            if detail['investigation']['status'] in {'WAITING_APPROVAL','COMPLETE','FAILED'}:break
            time.sleep(2)
        decision=detail.get('decision') or {};approval=detail.get('approval')
        report['investigation_status']=detail['investigation']['status']
        report['investigation_error']=detail['investigation'].get('state',{}).get('error')
        report['groq_decision']=decision
        if not approval or decision.get('action')!='REQUEST_BLOCK':raise RuntimeError('Real Groq did not produce an eligible REQUEST_BLOCK; no forced or mocked approval is permitted.')
        assert decision['result']['reasoning_provider']['name']=='groq'
        browser('apply',approval)
        with private.connect() as c:
            receipt=dict(c.execute(text('SELECT * FROM agent_executions WHERE approval_id=:id'),{'id':approval['id']}).mappings().one())
            assert receipt['status']=='EXECUTED';report['applied_receipt']=receipt['id'];report['apply_http_verification']=receipt['detail']['verification']
        stop_pay();stack('stop');stack('start');start_pay()
        report['services_restarted']=True
        browser('remove',approval,receipt)
        with private.connect() as c:
            record=c.execute(text('SELECT detail FROM agent_executions WHERE id=:id'),{'id':receipt['id']}).scalar_one()
            assert record['lifecycle_status']=='UNBLOCKED'
            report['unblock_result']=record['unblock_result']
            report['audit_events']=c.execute(text('SELECT event FROM agent_audit WHERE entity_id=:id ORDER BY created_at'),{'id':receipt['id']}).scalars().all()
        report['passed']=True
    except Exception as error:
        import traceback
        report['failure_location']=[dict(file=Path(frame.filename).name,line=frame.lineno,function=frame.name) for frame in traceback.extract_tb(error.__traceback__)]
        report['passed']=False;report['failure_type']=type(error).__name__;report['failure']=str(error) if isinstance(error,(RuntimeError,AssertionError)) else 'See service logs.'
        print('PayNova integration failed:',type(error).__name__,flush=True)
    finally:
        stop_pay()
        try:stack('stop');report['services_stopped']=True
        except Exception:report['services_stopped']=False
        if private:private.dispose()
        if created and report.get('services_stopped'):
            with admin.begin() as c:c.execute(text('DROP SCHEMA "'+schema+'" CASCADE'))
            report['private_schema_removed']=True
        after=source_snapshot(admin);report.update(source_before=before,source_after=after,historical_source_unchanged=before==after)
        admin.dispose();client.close()
        (directory/'report.json').write_text(json.dumps(report,indent=2,default=str));print('PayNova report:',directory/'report.json',flush=True)
    return 0 if report.get('passed') and report.get('historical_source_unchanged') and report.get('services_stopped') else 1

if __name__=='__main__':raise SystemExit(main())
