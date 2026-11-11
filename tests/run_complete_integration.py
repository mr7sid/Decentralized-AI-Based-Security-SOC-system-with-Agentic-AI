"""Actual clone-schema HTTP/worker/Groq integration. Explicit --live-groq required.

Creates no PostgreSQL database or roles. Only new synthetic events in a random
schema are used. Historical public rows are fingerprinted and never sent to AI.
"""
import argparse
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


def ports():
    while True:
        with socket.socket() as s:s.bind(('127.0.0.1',0));base=s.getsockname()[1]
        if base+4>65535:continue
        opened=[]
        try:
            for port in [base,base+2,base+3,base+4]:
                s=socket.socket();s.bind(('127.0.0.1',port));opened.append(s)
            with socket.socket() as s:s.bind(('127.0.0.1',0));front=s.getsockname()[1]
            if front not in [base,base+2,base+3,base+4]:return base,front
        except OSError:pass
        finally:
            for s in opened:s.close()


def main():
    p=argparse.ArgumentParser();p.add_argument('--live-groq',action='store_true');p.add_argument('--lifecycle-only',action='store_true');p.add_argument('--simulation-approvals',action='store_true');p.add_argument('--block-dashboard',action='store_true');p.add_argument('--login-dashboard',action='store_true');args=p.parse_args()
    if args.block_dashboard:args.simulation_approvals=True
    if args.login_dashboard:args.lifecycle_only=True
    if not any((args.live_groq,args.lifecycle_only,args.simulation_approvals)):raise SystemExit('Select --live-groq, --lifecycle-only or --simulation-approvals.')
    from dotenv import dotenv_values
    from sqlalchemy import create_engine,URL,text
    from sqlalchemy.engine import make_url
    from werkzeug.security import generate_password_hash
    from database.db import db
    import database.models
    from backend.agent.storage import metadata,CLONE,require_runtime_permissions
    from backend.testing.safety import clone_target
    from backend.testing.demo_runner import Demo
    from run_clone_regression import source_snapshot
    values=dotenv_values(ROOT/'.env')
    if args.live_groq and (values.get('AGENT_ALLOW_GROQ_EVIDENCE')!='1' or not values.get('GROQ_API_KEY')):raise SystemExit('Live Groq is not explicitly enabled/configured.')
    url=URL.create('postgresql',username=values.get('DB_USER'),password=values.get('DB_PASSWORD'),host='127.0.0.1',port=5432,database=CLONE)
    clone_target(url);runtime=clone_target(values['SOC_AGENT_DATABASE_URL'])
    admin=create_engine(url,connect_args={'connect_timeout':3})
    before=source_snapshot(admin)
    identity=uuid4().hex;schema='soc_demo_'+identity;profile='verify-'+identity[:12]
    directory=ROOT/'logs'/('complete_integration_'+identity);directory.mkdir()
    report={'database':CLONE,'schema':schema,'profile':profile,'original_database_used':False,'groq_mocked':False,'lifecycle_only':args.lifecycle_only,'packet_capture':False,'scenarios':[]}
    created=False;started=False
    environment=dict(os.environ)
    password=secrets.token_urlsafe(24)
    asset={'authorized':True,'adapter':'simulation','event_source':'controlled-soc-integration',
           'ingestion_key':secrets.token_urlsafe(48),'allowlist':[],'shared_ips':[],'dedicated_ips':[]}
    if args.simulation_approvals:
        # Synthetic identities in an ephemeral, expressly simulation-only asset.
        # These addresses are data values; no connection/traffic targets them.
        asset['dedicated_ips']=['8.8.8.8/32','9.9.9.9/32'];report['groq_mocked']=True
    environment.update(AGENT_USERS_JSON=json.dumps({'integration-analyst':{'password_hash':generate_password_hash(password),'roles':['admin'],'assets':['local-soc']},
        'block-viewer':{'password_hash':generate_password_hash(password),'roles':['investigator'],'assets':['local-soc']}}),
        AGENT_ASSETS_JSON=json.dumps({'local-soc':asset}),AGENT_SESSION_SECRET=secrets.token_urlsafe(64),
        PYTHONPATH=str(ROOT/'logs'/'agent_dependencies')+os.pathsep+str(ROOT),AGENT_AUTO_INVESTIGATE='1',
        AGENT_ALLOW_GROQ_EVIDENCE='1' if args.live_groq else '0',GROQ_API_KEY=values.get('GROQ_API_KEY',''),GROQ_MODEL='openai/gpt-oss-20b')
    base,front=ports();report['ports']={'central':base,'frontend':front}
    command=[str(ROOT/'venv'/'Scripts'/'python.exe'),'-B','-u','-m','backend.testing.managed']
    private=None
    def run(arguments,log):
        if arguments[0]=='start':
            actual=['powershell.exe','-NoProfile','-ExecutionPolicy','Bypass','-File',str(ROOT/'start_full_soc.ps1'),
                    '-Profile',profile,'-BasePort',str(base),'-FrontendPort',str(front),'-Schema',schema]
        elif arguments[0]=='stop':
            actual=['powershell.exe','-NoProfile','-ExecutionPolicy','Bypass','-File',str(ROOT/'stop_full_soc.ps1'),'-Profile',profile]
        else:actual=command+arguments
        with (directory/log).open('ab') as output:
            return subprocess.run(actual,cwd=ROOT,env=environment,stdout=output,stderr=subprocess.STDOUT,timeout=150,creationflags=subprocess.CREATE_NO_WINDOW).returncode
    def browser_check(pattern,approval=None):
        browser_env=dict(environment,SOC_FRONTEND_PORT=str(front),SOC_AGENT_TEST_PASSWORD=password,
            SOC_BLOCK_PHASE=pattern.replace(' ','-'),
            SOC_BLOCK_APPROVAL_ID=approval['id'] if approval else '',SOC_BLOCK_INCIDENT_ID=str(approval['incident_id']) if approval else '',
            SOC_BLOCK_JOB_ID=approval['investigation_id'] if approval else '')
        with (directory/'dashboard-browser.txt').open('ab') as output:
            code=subprocess.run(['cmd.exe','/d','/c','npx.cmd','playwright','test','--config','tests/integration/block.playwright.config.js',
                '--grep',pattern],cwd=ROOT/'frontend',env=browser_env,stdout=output,stderr=subprocess.STDOUT,timeout=180,creationflags=subprocess.CREATE_NO_WINDOW).returncode
        report.setdefault('dashboard_browser_checks',[]).append({'case':pattern,'exit_code':code})
        if code:raise RuntimeError('Actual block dashboard browser check failed.')
    try:
        with admin.begin() as c:
            assert not c.execute(text('SELECT 1 FROM pg_namespace WHERE nspname=:name'),{'name':schema}).scalar()
            c.execute(text('CREATE SCHEMA "'+schema+'"'));created=True
        private=create_engine(url,connect_args={'options':'-csearch_path='+schema,'connect_timeout':3})
        with private.begin() as c:
            db.metadata.create_all(c);metadata.create_all(c)
            quote=c.dialect.identifier_preparer.quote;role=quote(runtime.username)
            c.execute(text('GRANT USAGE ON SCHEMA "'+schema+'" TO '+role))
            for name in ('detections','incidents'):c.execute(text('GRANT SELECT ON "'+schema+'".'+name+' TO '+role))
            for name in metadata.tables:
                privileges='SELECT, INSERT' if name=='agent_audit' else 'SELECT, INSERT, UPDATE'
                c.execute(text('GRANT '+privileges+' ON "'+schema+'".'+name+' TO '+role))
        check=create_engine(runtime,connect_args={'options':'-csearch_path='+schema,'connect_timeout':3})
        try:
            with check.connect() as c:
                require_runtime_permissions(c)
                report['runtime_least_privilege_verified']=True
        finally:check.dispose()
        startargs=['start','--profile',profile,'--schema',schema,'--base-port',str(base),'--frontend-port',str(front)]
        if run(startargs,'startup.txt')!=0:raise RuntimeError('Managed startup failed; see the private startup report.')
        started=True
        statepath=ROOT/'logs'/'managed-soc'/profile/'processes.json'
        original_state=json.loads(statepath.read_text())
        if run(startargs,'duplicate_start.txt')!=0:raise RuntimeError('Idempotent startup check failed.')
        assert json.loads(statepath.read_text())['processes']==original_state['processes']
        report['duplicate_start_created_no_processes']=True
        if args.login_dashboard:
            browser_env=dict(environment,SOC_FRONTEND_PORT=str(front),SOC_AGENT_TEST_PASSWORD=password)
            with (directory/'login-browser.txt').open('ab') as output:
                result=subprocess.run(['cmd.exe','/d','/c','npx.cmd','playwright','test','--config','tests/integration/login.playwright.config.js'],
                    cwd=ROOT/'frontend',env=browser_env,stdout=output,stderr=subprocess.STDOUT,timeout=180,creationflags=subprocess.CREATE_NO_WINDOW)
            report['login_browser_exit_code']=result.returncode
            if result.returncode:raise RuntimeError('Actual dual-host dashboard login failed.')
        from unittest.mock import patch
        with patch.dict(os.environ,environment):
            for scenario in (('normal','auth','web','network','cross','agent','approval') if args.live_groq else ()):
                tool=Demo(profile,'local-soc',timeout=120,username='integration-analyst',password=password)
                try:
                    tool.login()
                    result=tool.run(scenario,count=5 if scenario in ('cross','agent','approval') else None)
                    report['scenarios'].append(result)
                    scores=[r['correlation_score'] for r in result['observations']]
                    if scenario=='normal':assert max(scores)<80,'Normal activity incorrectly became critical.'
                    else:
                        assert max(scores)==100,(scenario,max(scores))
                        assert result.get('decision'),(scenario,result.get('investigation'))
                        assert result['decision']['provider']['name']=='groq',scenario
                        assert result['investigation']['status']=='COMPLETE',scenario
                    expected_counts={'auth':9,'web':9,'network':16}
                    assert all(r['feature_count']==expected_counts[r['node']] for r in result['observations'])
                    print('Verified synthetic scenario:',scenario,'events:',result['event_count'],'maximum score:',max(scores),'agent:',(result.get('investigation') or {}).get('status'),flush=True)
                finally:tool.session.close()
            if args.simulation_approvals:
                from backend.testing.managed import process_token
                worker=next(r for r in original_state['processes'] if r['name']=='worker')
                for entry in reversed(worker['identities']):
                    if entry['token'] and process_token(entry['pid'])==entry['token']:
                        subprocess.run(['taskkill.exe','/PID',str(entry['pid']),'/T','/F'],check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW)
                from backend.agent.worker import run_once
                def test_reasoner(state,config):
                    return {'recommended_action':'REQUEST_BLOCK','reasoning':'Synthetic simulation test: multiple scoped observations require analyst review.',
                        'supporting_detection_ids':[r['id'] for r in state['evidence']],'confidence':.8,'uncertainty':'Simulation test only; no external enforcement is requested.'}
                from backend.agent.config import load_settings
                agent=create_engine(runtime,connect_args={'options':'-csearch_path='+schema,'connect_timeout':3})
                try:
                    config=load_settings();report['approval_http_checks']=[]
                    for source,action in [('8.8.8.8','approve'),('9.9.9.9','reject'),(None,None)]:
                        tool=Demo(profile,'local-soc',timeout=30,username='integration-analyst',password=password)
                        try:
                            tool.login();csrf=tool.csrf;tool.csrf=None
                            result=tool.run('cross',count=5,simulation_target=source)
                            tool.csrf=csrf
                            if action=='approve':
                                recovery_env=dict(environment,SOC_AGENT_DATABASE_URL=values['SOC_AGENT_DATABASE_URL'],
                                    SOC_RUNTIME_SCHEMA=schema,AGENT_ALLOW_GROQ_EVIDENCE='0',PGOPTIONS='-csearch_path='+schema)
                                recovery=[str(ROOT/'venv'/'Scripts'/'python.exe'),'-B',str(ROOT/'tests'/'recovery_worker.py')]
                                with (directory/'worker-recovery.txt').open('wb') as output:
                                    crashed=subprocess.run(recovery+['--crash-before-reasoning'],env=recovery_env,cwd=ROOT,stdout=output,stderr=subprocess.STDOUT,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
                                    assert crashed.returncode==37
                                    with private.begin() as c:
                                        checkpoint=c.execute(text("SELECT id,state FROM agent_investigations WHERE status='RUNNING' ORDER BY created_at LIMIT 1")).mappings().one()
                                        assert len(checkpoint['state']['completed'])==4
                                        c.execute(text("UPDATE agent_investigations SET lease_until=now()-interval '1 second' WHERE id=:id"),{'id':checkpoint['id']})
                                    resumed=subprocess.run(recovery,env=recovery_env,cwd=ROOT,stdout=output,stderr=subprocess.STDOUT,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
                                    assert resumed.returncode==0
                                with private.connect() as c:
                                    recovered=c.execute(text('SELECT status,attempts FROM agent_investigations WHERE id=:id'),{'id':checkpoint['id']}).mappings().one()
                                report['worker_process_recovery']={'crash_exit_code':37,'saved_stages':4,'status':recovered['status'],'attempts':recovered['attempts']}
                                assert recovered['status']=='WAITING_APPROVAL' and recovered['attempts']==2
                            for _ in range(20):
                                if not run_once(agent,config,test_reasoner):break
                            detail=tool.wait(result['incidents'][-1]);approval=detail.get('approval')
                            report.setdefault('simulation_policy_results',[]).append({'case':action or 'protected_address',
                                'action':detail.get('decision',{}).get('action'),'policy':detail.get('decision',{}).get('result',{}).get('policy')})
                            assert detail['decision']['result']['reasoning_provider']['name']=='injected_test_reasoner'
                            if source is None:
                                assert detail['decision']['action']=='ALERT' and not approval
                                report['approval_http_checks'].append({'case':'protected_address','action':'ALERT','approval_created':False});continue
                            assert approval and approval['status']=='PENDING'
                            if args.block_dashboard and source=='8.8.8.8':
                                browser_check('complete simulated',approval)
                                record=tool.request('GET','central','/api/agent/block-management?approval_id='+approval['id'])['data']['items'][0]
                                assert record['status']=='UNBLOCKED' and record['unblocked_by']=='integration-analyst'
                                report['dashboard_unblocked_record']=record['id']
                                report['approval_http_checks'].append({'case':'actual_dashboard_lifecycle','status':'UNBLOCKED','enforced':False})
                                continue
                            if args.block_dashboard and source=='9.9.9.9':action='approve'
                            payload={'reason':'Controlled simulation workflow '+tool.run_id}
                            selected=tool.request('POST','central','/api/agent/approvals/'+approval['id']+'/'+action,payload)['data']
                            expected='APPROVED' if action=='approve' else 'REJECTED';assert selected['status']==expected
                            again=tool.request('POST','central','/api/agent/approvals/'+approval['id']+'/'+action,payload)['data'];assert again['id']==selected['id']
                            check={'case':action,'status':expected,'duplicate_decision_idempotent':True}
                            if action=='approve':
                                receipt=tool.request('POST','central','/api/agent/approvals/'+approval['id']+'/execute',{})['data']
                                duplicate=tool.request('POST','central','/api/agent/approvals/'+approval['id']+'/execute',{})['data']
                                assert receipt['status']=='SIMULATED' and not receipt['detail']['enforced'] and receipt['id']==duplicate['id']
                                check.update(receipt='SIMULATED',duplicate_execution_idempotent=True,enforced=False)
                                if args.block_dashboard and source=='9.9.9.9':
                                    with private.begin() as c:
                                        role=c.dialect.identifier_preparer.quote(runtime.username)
                                        c.execute(text('REVOKE UPDATE ON "'+schema+'".agent_blocks FROM '+role))
                                        # Retain row-lock permission while denying status writes.
                                        c.execute(text('GRANT UPDATE (id) ON "'+schema+'".agent_blocks TO '+role))
                                    try:browser_check('failed removal')
                                    finally:
                                        with private.begin() as c:c.execute(text('GRANT UPDATE ON "'+schema+'".agent_blocks TO '+role))
                                    record=tool.request('GET','central','/api/agent/block-management/'+receipt['id'])['data']
                                    assert record['status']=='ACTIVE' and record['last_unblock_attempt']['status']=='FAILED'
                            else:
                                refused=tool.session.post(tool.url('central','/api/agent/approvals/'+approval['id']+'/execute'),json={},headers={'X-CSRF-Token':csrf},timeout=5)
                                assert refused.status_code==409;check['execution_denied_http']=409
                            report['approval_http_checks'].append(check)
                        finally:tool.session.close()
                finally:agent.dispose()
            if args.block_dashboard:
                assert run(['stop','--profile',profile],'restart-stop.txt')==0
                base,front=ports();report['restart_ports']={'central':base,'frontend':front}
                assert run(['start','--profile',profile,'--schema',schema,'--base-port',str(base),'--frontend-port',str(front)],'restart-start.txt')==0
                browser_check('persisted lifecycle')
                report['block_history_survived_server_restart']=True
            # Verify the frontend's actual development proxy reaches this backend.
            import requests
            client=requests.Session();client.trust_env=False
            try:
                status=client.get(f'http://127.0.0.1:{front}/api/agent/status',timeout=5)
                assert status.status_code==200 and status.json()['data']['enabled']
                report['frontend_proxy_verified']=True
            finally:client.close()
        with private.connect() as c:
            report['stored_detections']=c.execute(text('SELECT count(*) FROM detections')).scalar()
            report['attributed_detections']=c.execute(text('SELECT count(*) FROM agent_asset_evidence')).scalar()
            report['decisions_by_provider']=dict(c.execute(text("SELECT result->'reasoning_provider'->>'name',count(*) FROM agent_decisions GROUP BY 1")).all())
            report['real_blocks']=c.execute(text("SELECT count(*) FROM agent_blocks WHERE status='ACTIVE'")).scalar()
            report['simulated_active_states']=c.execute(text("SELECT count(*) FROM agent_blocks WHERE status='BLOCK_SIMULATED'")).scalar()
            assert report['real_blocks']==0
            assert report['stored_detections']==report['attributed_detections']
            assert c.execute(text("SELECT count(*) FROM detections WHERE canonical_payload->'asset_context'->>'synthetic' != 'true'")).scalar()==0
        report['passed']=True
    except Exception as error:
        report['passed']=False;report['failure_type']=type(error).__name__
        print('Integration failed:',type(error).__name__,'See private reports; no credentials are printed.',flush=True)
    finally:
        # Stop only the named managed run; leave historical/public records intact.
        try:
            report['shutdown_exit_code']=run(['stop','--profile',profile],'shutdown.txt')
            report['services_stopped']=report['shutdown_exit_code']==0
        except Exception:report['services_stopped']=False
        if private:private.dispose()
        if created and report.get('services_stopped'):
            with admin.begin() as c:c.execute(text('DROP SCHEMA "'+schema+'" CASCADE'))
            report['private_schema_removed']=True
        after=source_snapshot(admin);report['historical_source_unchanged']=before==after
        report['source_before']=before;report['source_after']=after
        admin.dispose()
        (directory/'report.json').write_text(json.dumps(report,indent=2))
        print('Integration report:',directory/'report.json',flush=True)
    return 0 if report.get('passed') and report.get('historical_source_unchanged') and report.get('services_stopped') else 1

if __name__=='__main__':raise SystemExit(main())
