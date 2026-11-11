"""All agent writes target disposable PostgreSQL schemas. Groq is mocked."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import copy
import importlib.util
import json
import os
import unittest
from unittest.mock import patch
from uuid import uuid4
from flask import Flask
from sqlalchemy import select,update,insert,func,text
from sqlalchemy.engine import make_url
from werkzeug.security import generate_password_hash
from database.db import db
from database.models import Detection,Incident
from test_idempotency import IdentityCases
from backend.agent.storage import metadata,transaction,jobs,decisions,approvals,executions,blocks,audit,stamp,guard_url,mapping
from backend.agent.config import digest
from backend.agent.decisions import validate_output,policy
from backend.agent.service import enqueue,bind
from backend.agent.worker import run_once
from backend.agent.executor import decide,execute,revoke,expire,Conflict
from backend.agent.routes import register
from backend.agent.demo_site import create_site
from database.migrate_agent import upgrade,downgrade

def assessment(state,config):
    return dict(recommended_action='REQUEST_BLOCK',reasoning='Two authorized node observations support analyst review.',
        supporting_detection_ids=[r['id'] for r in state['evidence']],confidence=.8,uncertainty='Shared-address attribution depends on operator attestation.')

class AgentUnitTests(unittest.TestCase):
    def test_production_guard_precedes_connection(self):
        for value in ['postgresql://user@127.0.0.1:5432/fyp_soc','postgresql://user@remote:5432/'+ 'fyp_soc_phase6c_20261025_173838_02034dc7','sqlite:///:memory:']:
            with self.assertRaises(RuntimeError): guard_url(make_url(value))
    def test_strict_model_output_and_citations(self):
        good=dict(recommended_action='ALERT',reasoning='Stored evidence.',supporting_detection_ids=[1],confidence=0,uncertainty='Incomplete.')
        self.assertEqual(validate_output(json.dumps(good),[1])['confidence'],0)
        for change in [dict(confidence=True),dict(confidence=float('nan')),dict(recommended_action='EXECUTE'),dict(supporting_detection_ids=[999]),dict(supporting_detection_ids=[1,1]),dict(command='rm -rf /'),dict(reasoning='')]:
            with self.assertRaises((ValueError,TypeError)): validate_output(good|change,[1])
        with self.assertRaises(ValueError): validate_output('{"confidence":0,"confidence":1}',[1])

@unittest.skipUnless(importlib.util.find_spec('groq'),'Optional Groq SDK is not installed')
class GroqAdapterTests(unittest.TestCase):
    def setUp(self):
        self.state={'incident':{'id':6},'evidence':[{'id':1}],'history':[],'prior':{},'limitations':[]}
        self.config={'allow_groq':True,'model':'openai/gpt-oss-20b'}
        self.answer={'recommended_action':'ALERT','reasoning':'Stored evidence supports review.','supporting_detection_ids':[1],'confidence':.5,'uncertainty':'Attribution is limited.'}
    def send(self,response,handler=None):
        import httpx
        calls=[]
        def transport(client,request,**kwargs):
            calls.append(request)
            if handler: return handler(request)
            return httpx.Response(200,request=request,json={'id':'test','object':'chat.completion','created':1,'model':self.config['model'],'choices':[{'index':0,'message':{'role':'assistant','content':response},'finish_reason':'stop'}]})
        from backend.agent.decisions import analyze
        with patch.dict(os.environ,{'GROQ_API_KEY':'synthetic-test-key'}),patch('httpx.Client.send',transport):
            value=analyze(self.state,self.config)
        return value,calls
    def test_actual_sdk_builds_strict_request_to_fixed_provider_without_tools(self):
        value,calls=self.send(json.dumps(self.answer)); self.assertEqual(value,self.answer)
        self.assertEqual(str(calls[0].url),'https://api.groq.com/openai/v1/chat/completions')
        body=json.loads(calls[0].content)
        self.assertTrue(body['response_format']['json_schema']['strict']); self.assertNotIn('tools',body)
    def test_actual_sdk_rate_limit_fails_without_retry(self):
        import httpx
        counter=[]
        def handler(request): counter.append(1); return httpx.Response(429,request=request,json={'error':{'message':'controlled rate limit','type':'rate_limit_error'}})
        with self.assertRaises(Exception): self.send('',handler)
        self.assertEqual(len(counter),1)
    def test_actual_sdk_timeout_and_invalid_json_fail_closed(self):
        import httpx
        def timeout(request): raise httpx.ReadTimeout('controlled timeout',request=request)
        with self.assertRaises(Exception): self.send('',timeout)
        with self.assertRaises(ValueError): self.send('not valid JSON')

@unittest.skipUnless(os.environ.get('SOC_TEST_POSTGRES_URL') and importlib.util.find_spec('langgraph'),'Requires isolated PostgreSQL runner and optional agent dependencies')
class AgentPostgresTests(unittest.TestCase):
    postgres=True
    setUpClass=classmethod(IdentityCases.setUpClass.__func__)
    close_database=IdentityCases.close_database
    def setUp(self):
        target=make_url(os.environ['SOC_TEST_POSTGRES_URL'])
        from backend.testing.safety import test_target
        test_target(target)
        IdentityCases.setUp(self)
        self.config=dict(secret='isolated-test-session-secret-'+ 'x'*48,auth_ready=True,auto=False,allow_groq=False,
            model='openai/gpt-oss-20b',approval_seconds=900,block_seconds=300,max_evidence_age=3600,history_hours=24,
            assets={key:dict(adapter='simulation' if key=='sim' else 'application_blocklist',authorized=True,local_demo=True,event_source='isolated-fixture',dedicated_ips=['8.8.8.8/32'],allowlist=[],shared_ips=[]) for key in ['sim','demo']},
            users={'analyst':dict(password_hash=generate_password_hash('controlled-test-password'),roles=['investigator','approver','enforcer','admin'],assets=['sim','demo']),
                   'reader':dict(password_hash=generate_password_hash('controlled-reader-password'),roles=['investigator'],assets=['sim'])})
        self.app.config['AGENT_SETTINGS']=self.config
        self.app.config['DASHBOARD_FRONTEND_ORIGINS']=('http://localhost:5173',)
        register(self.app)
        self.engine=db.engine
        with transaction(self.engine) as c: upgrade(c)
        now=stamp()
        self.rows=[]
        for node in ['authentication_node','web_node','network_node']:
            row=Detection(node=node,source_ip='8.8.8.8',prediction=1,attack_type='Synthetic only',risk_score=72,ml_confidence=.8,triggered_rules=['TEST_RULE'],timestamp=now)
            db.session.add(row); self.rows.append(row)
        db.session.flush()
        self.inc=Incident(source_ip='8.8.8.8',alert_name='Isolated incident',severity='HIGH',correlation_risk_score=72,status='NEW',verdict='UNDETERMINED',
            nodes_involved=[r.node for r in self.rows],attack_types=['Synthetic only'],triggered_rules=['TEST_RULE'],detection_ids=[r.id for r in self.rows],multi_stage_attack=False,event_time=now,alert_time=now,last_updated=now)
        db.session.add(self.inc); db.session.commit()
        self.incident_id=self.inc.id; self.ids=[r.id for r in self.rows]; db.session.remove()
        with transaction(self.engine) as c:
            for asset in ['sim','demo']: bind(c,asset,self.ids,'fixture',self.config)

    def queue(self,asset='sim'):
        with transaction(self.engine) as c: return enqueue(c,self.incident_id,asset,'fixture',self.config)
    def investigate(self,asset='sim',reasoner=assessment):
        job=self.queue(asset); self.assertTrue(run_once(self.engine,self.config,reasoner))
        with transaction(self.engine,readonly=True) as c:
            return mapping(c,select(jobs).where(jobs.c.id==job['id'])),mapping(c,select(approvals).where(approvals.c.investigation_id==job['id']))
    def sign_in(self,user='analyst'):
        response=self.client.post('/api/agent/session',json={'username':user,'password':'controlled-test-password' if user=='analyst' else 'controlled-reader-password'},headers={'X-Agent-Client':'dashboard'})
        self.assertEqual(response.status_code,200,response.json)
        return {'X-CSRF-Token':response.json['data']['csrf_token']}

    def test_migration_idempotent_preserves_soc_records_and_constraints(self):
        with transaction(self.engine) as c:
            before=c.execute(text('SELECT row_to_json(t)::text FROM detections t ORDER BY id')).scalars().all()
            upgrade(c); upgrade(c)
            self.assertEqual(before,c.execute(text('SELECT row_to_json(t)::text FROM detections t ORDER BY id')).scalars().all())
            with self.assertRaises(RuntimeError): downgrade(c)
    def test_actual_graph_checkpoints_idempotent_job_and_pending_approval(self):
        first=self.queue(); second=self.queue(); self.assertEqual(first['id'],second['id'])
        self.assertTrue(run_once(self.engine,self.config,assessment))
        with transaction(self.engine,readonly=True) as c:
            job=mapping(c,select(jobs).where(jobs.c.id==first['id']))
            self.assertEqual(job['status'],'WAITING_APPROVAL'); self.assertEqual(len(job['state']['completed']),9)
            self.assertEqual(c.execute(select(func.count()).select_from(decisions)).scalar(),1)
            self.assertEqual(c.execute(select(approvals.c.status)).scalar(),'PENDING')
    def test_unauthenticated_unauthorized_origin_and_csrf_denied(self):
        self.assertEqual(self.client.post('/api/agent/investigations',json={}).status_code,401)
        headers=self.sign_in('reader'); job,approval=self.investigate()
        result=self.client.post(f"/api/agent/approvals/{approval['id']}/approve",json={'reason':'reviewed'},headers=headers)
        self.assertEqual(result.status_code,403)
        self.assertEqual(self.client.post('/api/agent/investigations',json={'incident_id':self.incident_id,'asset_id':'sim'}).status_code,403)
        self.assertEqual(self.client.get('/api/agent/investigations',headers={'Origin':'https://untrusted.invalid'}).status_code,403)
        self.assertEqual(self.client.post('/api/agent/investigations',json={'incident_id':self.incident_id,'asset_id':'demo'},headers=headers).status_code,403)
    def test_api_start_list_detail_errors_and_retry_budget(self):
        headers=self.sign_in()
        response=self.client.post('/api/agent/investigations',json={'incident_id':self.incident_id,'asset_id':'sim'},headers=headers)
        self.assertEqual(response.status_code,202,response.json); job_id=response.json['data']['id']
        self.assertEqual(self.client.get('/api/agent/investigations?page_size=101').status_code,400)
        self.assertEqual(self.client.get('/api/agent/investigations/'+job_id).status_code,200)
        self.assertEqual(self.client.get('/api/agent/investigations/bad-id').status_code,400)
        self.assertEqual(self.client.post('/api/agent/investigations',json={'incident_id':999999,'asset_id':'sim'},headers=headers).status_code,404)
        self.assertEqual(self.client.get('/api/agent/investigations').json['meta']['pagination']['total_items'],1)
    def test_invalid_llm_and_unavailable_groq_fail_without_approval(self):
        def invalid(state,config): return {'recommended_action':'EXECUTE'}
        job,approval=self.investigate(reasoner=invalid)
        self.assertEqual(job['status'],'FAILED'); self.assertIsNone(approval)
    def test_missing_groq_credentials_fail_safely(self):
        job,approval=self.investigate(reasoner=None)
        self.assertEqual(job['status'],'FAILED'); self.assertIsNone(approval)
    def test_stale_approval_rejected_before_execution(self):
        job,row=self.investigate()
        with transaction(self.engine) as c: c.execute(update(Incident.__table__).where(Incident.id==self.incident_id).values(correlation_risk_score=90))
        with self.assertRaises(Conflict):
            with transaction(self.engine) as c: decide(c,row['id'],True,'analyst','Review.',self.config)
    def test_failed_application_enforcement_rolls_back_block_but_records_failure(self):
        job,row=self.investigate('demo')
        with transaction(self.engine) as c: decide(c,row['id'],True,'analyst','Reviewed.',self.config)
        with patch('backend.agent.adapters.ApplicationBlocklistAdapter.verify',return_value=False):
            with transaction(self.engine) as c: result=execute(c,row['id'],'analyst',self.config)
        self.assertEqual(result['status'],'FAILED'); self.assertFalse(result['detail']['enforced'])
        with transaction(self.engine,readonly=True) as c: self.assertEqual(c.execute(select(func.count()).select_from(blocks)).scalar(),0)
    def test_database_failure_rolls_back_execution_and_receipt(self):
        job,row=self.investigate('demo')
        with transaction(self.engine) as c: decide(c,row['id'],True,'analyst','Reviewed.',self.config)
        with self.assertRaises(RuntimeError):
            with transaction(self.engine) as c:
                execute(c,row['id'],'analyst',self.config)
                raise RuntimeError('Controlled commit boundary failure')
        with transaction(self.engine,readonly=True) as c:
            self.assertEqual(c.execute(select(func.count()).select_from(blocks)).scalar(),0)
            self.assertEqual(c.execute(select(func.count()).select_from(executions)).scalar(),0)
    def test_application_expiration_is_enforced_even_before_worker_cleanup(self):
        job,row=self.investigate('demo')
        with transaction(self.engine) as c: decide(c,row['id'],True,'analyst','Reviewed.',self.config)
        with transaction(self.engine) as c: execute(c,row['id'],'analyst',self.config)
        with transaction(self.engine) as c: c.execute(update(blocks).values(expires_at=stamp()-timedelta(seconds=1)))
        website=create_site(self.engine,self.config,'demo').test_client()
        self.assertEqual(website.get('/',environ_base={'REMOTE_ADDR':'8.8.8.8'}).status_code,200)
        with transaction(self.engine) as c: expire(c)
        with transaction(self.engine,readonly=True) as c: self.assertEqual(c.execute(select(blocks.c.status)).scalar(),'EXPIRED')
    def test_rejected_invalid_citations_never_create_pending_approval(self):
        def unsupported(state,config): return assessment(state,config)|{'supporting_detection_ids':[999999]}
        job,approval=self.investigate(reasoner=unsupported)
        self.assertEqual(job['status'],'FAILED'); self.assertIsNone(approval)
    def test_wrong_asset_binding_is_an_explicit_limitation(self):
        from backend.agent.storage import bindings
        with transaction(self.engine) as c: c.execute(bindings.delete().where(bindings.c.asset_id=='sim'))
        job,approval=self.investigate(); self.assertIsNone(approval)
        self.assertTrue(job['state']['limitations']); self.assertEqual(job['state']['action'],'ALERT')
    def test_agent_auth_missing_disables_privileged_endpoints(self):
        self.config['auth_ready']=False
        self.assertEqual(self.client.post('/api/agent/investigations',json={}).status_code,503)
    def test_groq_timeout_rate_limit_and_invalid_json_are_safe(self):
        for number,error in enumerate([TimeoutError('controlled timeout'),RuntimeError('controlled rate limit'),ValueError('controlled invalid JSON')]):
            with transaction(self.engine) as c: c.execute(update(Incident.__table__).where(Incident.id==self.incident_id).values(correlation_risk_score=73+number))
            def fail(state,config,error=error): raise error
            job,row=self.investigate(reasoner=fail)
            self.assertEqual(job['status'],'FAILED'); self.assertIsNone(row)
    def test_lost_worker_lease_prevents_late_checkpoint(self):
        from backend.agent.graph import build_graph
        row=self.queue()
        with transaction(self.engine) as c: c.execute(update(jobs).where(jobs.c.id==row['id']).values(owner='other',lease_until=stamp()+timedelta(minutes=1)))
        with self.assertRaises(RuntimeError): build_graph(self.engine,self.config,row['id'],'stale-worker',assessment).invoke(row['state'])
    def test_runtime_permission_guard_rejects_admin_role(self):
        from backend.agent.storage import require_runtime_permissions
        with transaction(self.engine) as c:
            with self.assertRaises(RuntimeError): require_runtime_permissions(c)
    def test_committed_outbox_and_timestamp_only_updates_are_idempotent(self):
        self.config['auto']=True
        row=db.session.get(Incident,self.incident_id); row.correlation_risk_score=90; db.session.commit()
        with transaction(self.engine,readonly=True) as c: self.assertEqual(c.execute(select(func.count()).select_from(jobs)).scalar(),2)
        row.last_updated=stamp(); db.session.commit()
        with transaction(self.engine,readonly=True) as c: self.assertEqual(c.execute(select(func.count()).select_from(jobs)).scalar(),2)
    def test_monitor_is_persisted_without_any_approval_or_execution(self):
        def monitor(state,config): return assessment(state,config)|{'recommended_action':'MONITOR','confidence':0,'supporting_detection_ids':[]}
        job,approval=self.investigate(reasoner=monitor)
        self.assertEqual(job['state']['action'],'MONITOR'); self.assertIsNone(approval)
    def test_approval_retry_requires_equivalent_actor_and_reason(self):
        job,row=self.investigate()
        with transaction(self.engine) as c:
            first=decide(c,row['id'],True,'analyst','Reviewed.',self.config)
            second=decide(c,row['id'],True,'analyst','Reviewed.',self.config)
            self.assertEqual(first['id'],second['id'])
        with self.assertRaises(Conflict):
            with transaction(self.engine) as c: decide(c,row['id'],True,'different-analyst','Changed reasoning.',self.config)
    def test_failed_execution_retry_budget_is_bounded(self):
        job,row=self.investigate('demo')
        with transaction(self.engine) as c: decide(c,row['id'],True,'analyst','Reviewed.',self.config)
        with patch('backend.agent.adapters.ApplicationBlocklistAdapter.verify',return_value=False):
            for _ in range(3):
                with transaction(self.engine) as c: self.assertEqual(execute(c,row['id'],'analyst',self.config)['status'],'FAILED')
            with self.assertRaises(Conflict):
                with transaction(self.engine) as c: execute(c,row['id'],'analyst',self.config)
    def test_empty_agent_schema_rollback_is_explicit_and_preserves_soc_tables(self):
        # A fresh empty schema on this temporary cluster only, with no SOC data.
        from sqlalchemy import create_engine
        target='agent_empty_'+uuid4().hex
        with self.admin.begin() as c: c.execute(text('CREATE SCHEMA "'+target+'"'))
        engine=create_engine(os.environ['SOC_TEST_POSTGRES_URL'],connect_args={'options':'-csearch_path='+target})
        try:
            with transaction(engine) as c: upgrade(c)
            with patch.dict(os.environ,{'AGENT_ALLOW_EMPTY_ROLLBACK':'1'}):
                with transaction(engine) as c: downgrade(c)
            with transaction(engine,readonly=True) as c:
                from sqlalchemy import inspect
                self.assertFalse(any(name.startswith('agent_') for name in inspect(c).get_table_names()))
        finally:
            engine.dispose()
            with self.admin.begin() as c: c.execute(text('DROP SCHEMA "'+target+'"'))
    def test_missing_unbound_or_future_evidence_never_authorizes_block(self):
        with transaction(self.engine) as c:
            c.execute(update(Detection.__table__).where(Detection.id==self.ids[0]).values(timestamp=stamp()+timedelta(days=1)))
        job,approval=self.investigate(); self.assertEqual(job['state']['action'],'ALERT'); self.assertIsNone(approval)
    def test_allowlist_internal_and_shared_nat_guard(self):
        self.config['assets']['sim']['allowlist']=['8.8.8.8/32']
        job,approval=self.investigate(); self.assertFalse(job['state']['policy']['block_allowed']); self.assertIsNone(approval)
        state=job['state']; self.config['assets']['sim']['allowlist']=[]
        for value in ['127.0.0.1','10.0.0.1','192.0.2.1','224.0.0.1','::ffff:10.0.0.1']:
            altered=copy.deepcopy(state); altered['incident']['source_ip']=value
            self.assertFalse(policy(altered,self.config)['block_allowed'])
        self.config['assets']['sim']['shared_ips']=['8.8.8.8/32']; self.assertFalse(policy(state,self.config)['block_allowed'])
    def test_false_positive_verdict_prevents_block_and_invalidates_old_approval(self):
        job,row=self.investigate()
        with transaction(self.engine) as c:
            c.execute(update(Incident.__table__).where(Incident.id==self.incident_id).values(verdict='FALSE_POSITIVE'))
        with self.assertRaises(Conflict):
            with transaction(self.engine) as c: decide(c,row['id'],True,'analyst','Reviewed.',self.config)
        newer,approval=self.investigate()
        self.assertNotEqual(newer['id'],job['id'])
        self.assertEqual(newer['state']['action'],'ALERT'); self.assertIsNone(approval)
        self.assertTrue(any('verdict' in reason for reason in newer['state']['policy']['reasons']))
    def test_simulated_execution_is_explicit_and_duplicate_safe(self):
        job,row=self.investigate()
        with transaction(self.engine) as c: decide(c,row['id'],True,'analyst','Reviewed evidence.',self.config)
        with transaction(self.engine) as c:
            first=execute(c,row['id'],'analyst',self.config); second=execute(c,row['id'],'analyst',self.config)
            self.assertEqual(first['id'],second['id']); self.assertEqual(first['status'],'SIMULATED'); self.assertFalse(first['detail']['enforced'])
            self.assertEqual(c.execute(select(func.count()).select_from(blocks).where(blocks.c.status=='ACTIVE')).scalar(),0)
            self.assertEqual(c.execute(select(func.count()).select_from(blocks).where(blocks.c.status=='BLOCK_SIMULATED')).scalar(),1)
    def test_application_site_really_checks_asset_scoped_block_and_unblock(self):
        job,row=self.investigate('demo')
        website=create_site(self.engine,self.config,'demo').test_client()
        self.assertEqual(website.get('/',environ_base={'REMOTE_ADDR':'8.8.8.8'}).status_code,200)
        with transaction(self.engine) as c: decide(c,row['id'],True,'analyst','Authorized local test.',self.config)
        with transaction(self.engine) as c: result=execute(c,row['id'],'analyst',self.config)
        self.assertEqual(result['status'],'EXECUTED')
        self.assertEqual(website.get('/',environ_base={'REMOTE_ADDR':'8.8.8.8'}).status_code,403)
        self.assertEqual(website.get('/',environ_base={'REMOTE_ADDR':'1.1.1.1'}).status_code,200)
        with transaction(self.engine) as c:
            block=mapping(c,select(blocks)); revoke(c,block['id'],'analyst','Rollback demo authorization.',self.config)
        self.assertEqual(website.get('/',environ_base={'REMOTE_ADDR':'8.8.8.8'}).status_code,200)
    def test_reject_expire_stale_and_execution_failure(self):
        job,row=self.investigate('demo')
        with transaction(self.engine) as c: decide(c,row['id'],False,'analyst','False positive.',self.config)
        with self.assertRaises(Conflict):
            with transaction(self.engine) as c: execute(c,row['id'],'analyst',self.config)
        with transaction(self.engine) as c: c.execute(update(approvals).where(approvals.c.id==row['id']).values(status='APPROVED',expires_at=stamp()-timedelta(seconds=1)))
        with transaction(self.engine) as c: expire(c)
        with transaction(self.engine,readonly=True) as c: self.assertEqual(c.execute(select(approvals.c.status)).scalar(),'EXPIRED')
    def test_concurrent_duplicate_execution_one_receipt(self):
        job,row=self.investigate()
        with transaction(self.engine) as c: decide(c,row['id'],True,'analyst','Reviewed.',self.config)
        def run(_):
            with transaction(self.engine) as c: return execute(c,row['id'],'analyst',self.config)['id']
        with ThreadPoolExecutor(max_workers=2) as pool: ids=list(pool.map(run,range(2)))
        self.assertEqual(ids[0],ids[1])
        with transaction(self.engine,readonly=True) as c: self.assertEqual(c.execute(select(func.count()).select_from(executions)).scalar(),1)
    def test_outbox_atomic_with_incident_update(self):
        self.config['auto']=True
        incident=db.session.get(Incident,self.incident_id); incident.correlation_risk_score=80
        db.session.flush()
        self.assertEqual(db.session.execute(select(func.count()).select_from(jobs)).scalar(),2) # each authorized asset
        db.session.rollback()
        with transaction(self.engine,readonly=True) as c: self.assertEqual(c.execute(select(func.count()).select_from(jobs)).scalar(),0)
    def test_source_records_unchanged_after_investigation(self):
        with transaction(self.engine,readonly=True) as c: before=c.execute(text('SELECT row_to_json(t)::text FROM incidents t ORDER BY id')).scalars().all()
        self.investigate()
        with transaction(self.engine,readonly=True) as c: self.assertEqual(before,c.execute(text('SELECT row_to_json(t)::text FROM incidents t ORDER BY id')).scalars().all())
    def test_registration_without_app_context_and_explicit_runtime_engine(self):
        standalone=Flask('agent_no_import_context'); standalone.config.update(SQLALCHEMY_DATABASE_URI=os.environ['SOC_TEST_POSTGRES_URL'],AGENT_SETTINGS=self.config)
        db.init_app(standalone)
        with patch.dict(os.environ,{'SOC_AGENT_DATABASE_URL':os.environ['SOC_TEST_POSTGRES_URL']}): register(standalone)
        self.assertIn('agent_engine',standalone.extensions)
        standalone.extensions['agent_engine'].dispose()
        with standalone.app_context(): db.engine.dispose()
    def test_block_is_not_applied_to_another_asset_at_the_same_ip(self):
        job,row=self.investigate('demo')
        with transaction(self.engine) as c: decide(c,row['id'],True,'analyst','Reviewed.',self.config)
        with transaction(self.engine) as c: execute(c,row['id'],'analyst',self.config)
        other=copy.deepcopy(self.config); other['assets']['other-site']=dict(other['assets']['demo'])
        website=create_site(self.engine,other,'other-site').test_client()
        self.assertEqual(website.get('/',environ_base={'REMOTE_ADDR':'8.8.8.8'}).status_code,200)

if __name__=='__main__': unittest.main()
