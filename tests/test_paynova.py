"""Isolated PostgreSQL phases and deterministic PayNova request-gate tests."""
import importlib.util
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch
from uuid import uuid4
from flask import Flask
from sqlalchemy import select, update
from database.db import db
import test_agent as fixtures
from test_idempotency import IdentityCases
from backend.agent.storage import transaction, executions, blocks, mapping
from backend.agent.executor import decide, execute
from backend.agent.block_lifecycle import unblock
from backend.agent.paynova_recovery import finalize, recover
from backend.agent.paynova import CLIENT, validate_asset

spec=importlib.util.spec_from_file_location('paynova_gate',Path(__file__).resolve().parents[1]/'integrations/paynova/soc_integration.py')
gate=importlib.util.module_from_spec(spec);spec.loader.exec_module(gate)


class PayNovaSourceTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec('groq'),'Requires optional Groq SDK')
    def test_real_provider_request_explains_proposal_versus_execution_without_forcing_action(self):
        case=fixtures.GroqAdapterTests();case.setUp()
        case.state.update(asset_id='paynova',incident={'id':6,'source_ip':CLIENT})
        case.config.update(block_seconds=300,assets={'paynova':dict(adapter='paynova',authorized=True,local_demo=True,
            demo_client_ip=CLIENT,dedicated_ips=[CLIENT+'/32'],probe_port=5501,enforcement_key='x'*48)})
        result,calls=case.send(json.dumps(case.answer))
        self.assertEqual(result['recommended_action'],'ALERT')  # Never coerce provider output.
        request=json.loads(calls[0].content)
        self.assertIn('prior analyst approval is NOT required',request['messages'][1]['content'])
        scope=json.loads(request['messages'][-1]['content'])['verified_response_scope']
        self.assertEqual(scope['dedicated_test_client'],CLIENT);self.assertFalse(scope['external_ip_enforcement_allowed'])
    def test_request_gate_denies_before_handler_and_protects_management(self):
        from types import SimpleNamespace
        env=dict(PAYNOVA_SOC_ENABLED='1',PAYNOVA_SOC_URL='http://127.0.0.1:5500',PAYNOVA_ASSET_ID='paynova',
            PAYNOVA_ENFORCEMENT_KEY='x'*48,PAYNOVA_INGESTION_KEY='y'*48,PAYNOVA_EVENT_SOURCE='controlled-paynova-http',
            PAYNOVA_RUN_ID=str(uuid4()),PAYNOVA_TRUSTED_PROXIES='')
        app=Flask('gate-test');calls=[]
        with patch.dict(os.environ,env):gate.install_soc(app)
        @app.get('/login')
        def protected():calls.append(1);return 'accessible'
        @app.get('/dev/login-events')
        def management():return 'management'
        def read(session,url,params,**kwargs):
            data=dict(protocol=gate.PROTOCOL,asset_id='paynova',source_ip=params['ip'],blocked=params['ip']==CLIENT)
            return SimpleNamespace(status_code=200,content=b'{}',json=lambda:dict(data=data,signature=gate.sign(data,'x'*48)))
        client=app.test_client()
        with patch.object(gate.requests.Session,'get',read):
            self.assertEqual(client.get('/login',environ_overrides={'REMOTE_ADDR':CLIENT},headers={'X-Forwarded-For':'127.0.0.1'}).status_code,403)
            self.assertEqual(calls,[])
            self.assertEqual(client.get('/login',environ_overrides={'REMOTE_ADDR':'127.0.0.3'}).status_code,200)
            self.assertEqual(client.get('/dev/login-events').status_code,403)
            self.assertEqual(client.get('/dev/login-events',headers={'X-PayNova-Key':'x'*48}).status_code,200)
            self.assertEqual(client.get('/dev/login-events',headers={'X-PayNova-Key':'x'*48},environ_overrides={'REMOTE_ADDR':CLIENT}).status_code,403)
        with patch.object(gate.requests.Session,'get',side_effect=gate.requests.ConnectionError):
            self.assertEqual(client.get('/login').status_code,503)
            self.assertEqual(client.get('/dev/login-events',headers={'X-PayNova-Key':'x'*48}).status_code,200)
    def test_only_dedicated_pay_nova_loopback_exception_preserves_other_protection(self):
        from backend.agent.decisions import policy
        from backend.agent.storage import stamp
        asset=dict(adapter='paynova',authorized=True,local_demo=True,demo_client_ip=CLIENT,dedicated_ips=[CLIENT+'/32'],probe_port=5501,enforcement_key='x'*48)
        state=dict(asset_id='paynova',incident=dict(source_ip=CLIENT,status='OPEN'),limitations=[],
            evidence=[dict(id=n,node=node,prediction=1,risk_score=80,triggered_rules=[],timestamp=stamp().isoformat()) for n,node in [(1,'authentication_node'),(2,'web_node')]],
            analysis=dict(supporting_detection_ids=[1,2]),prior={})
        config=dict(assets={'paynova':asset},max_evidence_age=3600)
        self.assertTrue(policy(state,config)['block_allowed'])
        for ip in ['127.0.0.1','127.0.0.3','8.8.8.8','::1']:
            state['incident']['source_ip']=ip;self.assertFalse(policy(state,config)['block_allowed'])
    def test_untrusted_headers_are_ignored_and_proxy_chain_walks_from_right(self):
        import ipaddress
        self.assertEqual(gate.resolve_source(CLIENT,'8.8.8.8',[]),CLIENT)
        trusted=[ipaddress.ip_network('127.0.0.1/32')]
        self.assertEqual(gate.resolve_source('127.0.0.1','8.8.8.8, 127.0.0.2',trusted),CLIENT)
        with self.assertRaises(ValueError):gate.resolve_source('127.0.0.1','unknown',trusted)
    def test_pay_nova_config_refuses_external_targets_and_weak_credentials(self):
        asset=dict(adapter='paynova',authorized=True,local_demo=True,demo_client_ip=CLIENT,dedicated_ips=[CLIENT+'/32'],probe_port=5501,enforcement_key='x'*48)
        validate_asset(asset)
        for change in [dict(demo_client_ip='8.8.8.8'),dict(dedicated_ips=['127.0.0.0/8']),dict(local_demo=False),dict(enforcement_key='short'),dict(probe_port=5432)]:
            with self.assertRaises(ValueError):validate_asset(asset|change)


@unittest.skipUnless(os.getenv('SOC_TEST_POSTGRES_URL'),'Requires isolated PostgreSQL schemas')
class PayNovaPostgresTests(unittest.TestCase):
    postgres=True
    setUpClass=classmethod(IdentityCases.setUpClass.__func__)
    close_database=IdentityCases.close_database
    queue=fixtures.AgentPostgresTests.queue
    investigate=fixtures.AgentPostgresTests.investigate
    sign_in=fixtures.AgentPostgresTests.sign_in
    def setUp(self):
        fixtures.AgentPostgresTests.setUp(self)
        asset=self.config['assets']['demo']
        asset.update(adapter='paynova',demo_client_ip=CLIENT,dedicated_ips=[CLIENT+'/32'],probe_port=5501,enforcement_key='x'*48)
        for row in self.rows:row.source_ip=CLIENT;db.session.add(row)
        self.inc.source_ip=CLIENT;db.session.add(self.inc);db.session.commit();db.session.remove()
    def prepare(self):
        _,approval=self.investigate('demo')
        with transaction(self.engine) as c:decide(c,approval['id'],True,'analyst','Reviewed PayNova observations.',self.config)
        with transaction(self.engine) as c:receipt=execute(c,approval['id'],'analyst',self.config)
        self.assertEqual(receipt['status'],'VERIFYING');self.assertFalse(receipt['detail']['enforced'])
        return receipt
    def test_no_success_claim_before_committed_state_and_actual_http_proof(self):
        receipt=self.prepare()
        def verify(asset,asset_id,blocked):
            with transaction(self.engine,readonly=True) as c:
                row=mapping(c,select(blocks).where(blocks.c.asset_id==asset_id))
                self.assertEqual(row['status'],'ACTIVE')
            return {'http_status':403,'source_ip':CLIENT}
        with patch('backend.agent.paynova_recovery.probe',side_effect=verify):result=finalize(self.engine,self.config,receipt['id'])
        self.assertEqual(result['status'],'EXECUTED');self.assertTrue(result['detail']['enforced'])
    def test_failed_apply_probe_records_failure_and_removes_unverified_state(self):
        receipt=self.prepare()
        with patch('backend.agent.paynova_recovery.probe',side_effect=RuntimeError('unreachable')):result=finalize(self.engine,self.config,receipt['id'])
        self.assertEqual(result['status'],'FAILED')
        with transaction(self.engine,readonly=True) as c:self.assertEqual(mapping(c,select(blocks).where(blocks.c.asset_id=='demo'))['status'],'UNBLOCKED')
    def test_concurrent_verifiers_do_not_hold_pool_connections_waiting_for_http(self):
        from threading import Event
        from concurrent.futures import ThreadPoolExecutor
        receipt=self.prepare();entered=Event();release=Event()
        def verify(*args,**kwargs):entered.set();self.assertTrue(release.wait(5));return {'http_status':403}
        with patch('backend.agent.paynova_recovery.probe',side_effect=verify) as check,ThreadPoolExecutor(max_workers=1) as pool:
            first=pool.submit(finalize,self.engine,self.config,receipt['id'])
            self.assertTrue(entered.wait(5))
            try:
                second=finalize(self.engine,self.config,receipt['id'])
                self.assertEqual(second['status'],'VERIFYING');self.assertEqual(check.call_count,1)
            finally:release.set()
            self.assertEqual(first.result(timeout=5)['status'],'EXECUTED')
    def test_restart_recovers_pending_apply_and_unblock_once(self):
        receipt=self.prepare()
        with patch('backend.agent.paynova_recovery.probe',return_value={'http_status':403}):recover(self.engine,self.config)
        with transaction(self.engine) as c:pending,duplicate=unblock(c,receipt['id'],'analyst','Completed.',str(uuid4()))
        self.assertEqual(pending['status'],'VERIFYING')
        with patch('backend.agent.paynova_recovery.probe',return_value={'http_status':200}) as check:
            recover(self.engine,self.config);recover(self.engine,self.config)
            self.assertEqual(check.call_count,1)
        with transaction(self.engine,readonly=True) as c:self.assertEqual(mapping(c,select(executions).where(executions.c.id==receipt['id']))['detail']['lifecycle_status'],'UNBLOCKED')
    def test_failed_unblock_probe_restores_active_state_and_keeps_failure_audit(self):
        receipt=self.prepare()
        with patch('backend.agent.paynova_recovery.probe',return_value={'http_status':403}):finalize(self.engine,self.config,receipt['id'])
        with transaction(self.engine) as c:unblock(c,receipt['id'],'analyst','Completed.',str(uuid4()))
        with patch('backend.agent.paynova_recovery.probe',side_effect=RuntimeError('unreachable')):result=finalize(self.engine,self.config,receipt['id'])
        self.assertEqual(result['detail']['lifecycle_status'],'ACTIVE');self.assertFalse(result['detail']['unblock_attempts'][-1]['success'])
        with transaction(self.engine,readonly=True) as c:self.assertEqual(mapping(c,select(blocks).where(blocks.c.asset_id=='demo'))['status'],'ACTIVE')
    def test_service_read_endpoint_requires_secret_and_never_accepts_writes(self):
        path='/api/agent/paynova/demo/decision?ip='+CLIENT
        self.assertEqual(self.client.get(path).status_code,403)
        response=self.client.get(path,headers={'X-PayNova-Key':'x'*48})
        self.assertEqual(response.status_code,200,response.json);self.assertFalse(response.json['data']['blocked'])
        self.assertEqual(self.client.post(path,headers={'X-PayNova-Key':'x'*48},json={}).status_code,405)
