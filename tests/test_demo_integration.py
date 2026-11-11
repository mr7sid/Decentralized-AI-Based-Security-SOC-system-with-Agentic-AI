"""New integration defects and bounded scoring; synthetic data only."""
from datetime import datetime,timedelta,timezone
from types import SimpleNamespace
import copy
import json
import os
import unittest
from unittest.mock import patch
from uuid import uuid4

from backend.correlation.escalation import sustained_floor
from backend.agent.ingestion_identity import accept_node_context,sign_detection,verify_detection

T=datetime(2026,11,9,tzinfo=timezone.utc)

class SustainedScoringTests(unittest.TestCase):
    def event(self,node='authentication_node',seconds=0,**changes):
        return SimpleNamespace(**dict(dict(node=node,timestamp=T+timedelta(seconds=seconds),risk_score=75,prediction=1,ml_confidence=.75,
            triggered_rules=['A1_BRUTE_FORCE','A4_HIGH_FAILURE_RATIO'],canonical_payload={'behavior':{'login_failed':True}}),**changes))
    def test_auth_frequency_ratio_window_and_cap(self):
        rows=[self.event(seconds=i) for i in range(30)]
        self.assertEqual([sustained_floor(rows[:n],T+timedelta(seconds=30))[0] for n in [1,5,10,20,25,30]],[0,0,75,90,100,100])
        self.assertEqual(sustained_floor(rows,T+timedelta(seconds=300))[0],0)
        mixed=rows[:20]+[self.event(canonical_payload={'behavior':{'login_failed':False}}) for _ in range(20)]
        self.assertEqual(sustained_floor(mixed,T+timedelta(seconds=30))[0],0)
    def test_web_patterns_need_repetition_and_model_corroboration(self):
        rows=[self.event('web_node',triggered_rules=['W1_SQLI_OR_XSS_PATTERN','W2_PATH_TRAVERSAL_PATTERN','W5_ML_CORROBORATED']) for _ in range(5)]
        self.assertEqual(sustained_floor(rows,T)[0],100)
        self.assertEqual(sustained_floor(rows[:1],T)[0],0)
        for row in rows: row.triggered_rules=['W3_HIGH_FAILURE_RATIO']
        self.assertEqual(sustained_floor(rows,T)[0],0)
    def test_network_bursts_without_attack_corroboration_do_not_escalate(self):
        rows=[self.event('network_node',risk_score=96,triggered_rules=['N3_SYN_FLOOD','N3_RST_BURST']) for _ in range(3)]
        self.assertEqual(sustained_floor(rows,T)[0],100)
        for row in rows: row.triggered_rules=[]; row.ml_confidence=.99
        self.assertEqual(sustained_floor(rows,T)[0],0)
    def test_future_evidence_excluded(self):
        self.assertEqual(sustained_floor([self.event(seconds=100) for _ in range(30)],T)[0],0)

class IngestionIdentityTests(unittest.TestCase):
    def setUp(self):
        self.asset={'authorized':True,'adapter':'simulation','event_source':'synthetic-test','ingestion_key':'synthetic-test-ingestion-secret-'+'x'*32}
        self.context={'asset_id':'test','event_source':'synthetic-test','synthetic':True,'run_id':str(uuid4())}
    def test_unsigned_or_wrong_token_cannot_attribute(self):
        with patch.dict(os.environ,{'AGENT_ASSETS_JSON':json.dumps({'test':self.asset})}):
            with self.assertRaises(ValueError): accept_node_context({'asset_context':self.context},{})
            with self.assertRaises(ValueError): verify_detection({'asset_context':self.context},{'test':self.asset})
    def test_signature_binds_scope_and_entire_detection(self):
        event={'asset_context':self.context}
        with patch.dict(os.environ,{'AGENT_ASSETS_JSON':json.dumps({'test':self.asset})}):
            context=accept_node_context(event,{'Authorization':'Bearer '+self.asset['ingestion_key']})
            detection={'node':'web_node','event_id':str(uuid4()),'risk_score':75}
            sign_detection(detection,context)
            self.assertEqual(verify_detection(detection,{'test':self.asset}),context)
            modified=copy.deepcopy(detection);modified['risk_score']=100
            with self.assertRaises(ValueError): verify_detection(modified,{'test':self.asset})
    def test_legacy_event_is_not_attributed(self):
        self.assertIsNone(verify_detection({'node':'web_node'},{'test':self.asset}))
    def test_non_ascii_credentials_fail_validation_instead_of_raising_type_error(self):
        with patch.dict(os.environ,{'AGENT_ASSETS_JSON':json.dumps({'test':self.asset})}):
            with self.assertRaises(ValueError):accept_node_context({'asset_context':self.context},{'Authorization':'Bearer '+chr(233)})
            with self.assertRaises(ValueError):verify_detection({'asset_context':self.context,'asset_signature':chr(233)*64},{'test':self.asset})

class LifecycleUnitTests(unittest.TestCase):
    def test_connection_query_parameters_cannot_override_the_guarded_database_target(self):
        from sqlalchemy import URL
        from backend.agent.storage import CLONE,guard_url
        from backend.testing.safety import clone_target
        for key,value in [('dbname','fyp_soc'),('host','remote.invalid'),('port','5433'),('service','unapproved')]:
            url=URL.create('postgresql',host='127.0.0.1',port=5432,database=CLONE,query={key:value})
            with self.assertRaises(RuntimeError):guard_url(url)
            with self.assertRaises(RuntimeError):clone_target(url)
    def test_generator_rejects_a_manifest_port_that_could_redirect_credentials(self):
        import tempfile
        from pathlib import Path
        import backend.testing.demo_runner as runner
        from backend.agent.storage import CLONE
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);manifest=root/'logs'/'managed-soc'/'case'/'processes.json';manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({'ready':True,'database':CLONE,'ports':{'central':'5000@external.invalid','auth':5002,'web':5003,'network':5004,'frontend':5173}}))
            with patch.object(runner,'ROOT',root),patch('dotenv.dotenv_values',return_value={}):
                with self.assertRaises(ValueError):runner.Demo('case','test')
    def test_incident_fingerprint_is_independent_of_timezone_offset(self):
        from backend.agent.tools import fingerprint
        first={'id':1,'event_time':'2026-11-09T12:00:00+05:00','alert_time':'2026-11-09T12:00:00+05:00'}
        second=dict(first,event_time='2026-11-09T07:00:00+00:00',alert_time='2026-11-09T07:00:00+00:00')
        self.assertEqual(fingerprint(first),fingerprint(second))
    def test_heartbeat_retries_a_transient_windows_replacement_lock(self):
        import tempfile
        from pathlib import Path
        from backend.agent.worker import write_heartbeat
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'heartbeat.json';replace=Path.replace;attempts=[]
            def locked(source,target):
                attempts.append(1)
                if len(attempts)<3:raise PermissionError('controlled sharing violation')
                return replace(source,target)
            with patch.object(Path,'replace',locked):self.assertTrue(write_heartbeat(path,{'checked_at':1}))
            self.assertEqual(json.loads(path.read_text()),{'checked_at':1});self.assertEqual(len(attempts),3)
    @unittest.skipUnless(os.name=='nt','Windows process-identity behavior')
    def test_a_terminated_process_is_not_reported_alive_while_handle_is_open(self):
        import subprocess,sys
        from backend.testing.managed import process_token
        process=subprocess.Popen([sys.executable,'-c','pass'],creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            process.wait(timeout=10)
            self.assertIsNone(process_token(process.pid))
        finally:
            if process.poll() is None:process.kill()

@unittest.skipUnless(os.getenv('SOC_TEST_POSTGRES_URL'),'Requires explicitly isolated PostgreSQL runner')
class TrustedPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_idempotency import load_backend
        cls.backend=load_backend()
    def setUp(self):
        import test_agent
        self.postgres=True
        test_agent.AgentPostgresTests.setUp(self)
        self.config['assets']['sim']['ingestion_key']='synthetic-pipeline-key-'+'x'*48
        self.config['auto']=True
        self.environment=patch.dict(os.environ,{'AGENT_ASSETS_JSON':json.dumps(self.config['assets'])})
        self.environment.start();self.addCleanup(self.environment.stop)
    def close_database(self):
        from test_idempotency import IdentityCases
        IdentityCases.close_database(self)
    def signed(self):
        from test_idempotency import payload
        from backend.agent.storage import stamp
        data=payload(source_ip='8.8.8.8',prediction=1,risk_score=90,ml_confidence=.9,timestamp=stamp().isoformat(),
                     triggered_rules=['W1_SQLI_OR_XSS_PATTERN','W2_PATH_TRAVERSAL_PATTERN','W5_ML_CORROBORATED'])
        context={'asset_id':'sim','event_source':'isolated-fixture','synthetic':True,'run_id':str(uuid4())}
        sign_detection(data,context);return data
    def test_ingestion_attribution_precedes_outbox_and_retry_is_idempotent(self):
        from sqlalchemy import select,func
        from backend.agent.storage import transaction,bindings,jobs
        data=self.signed();r=self.client.post('/api/detections',json=data)
        self.assertEqual(r.status_code,201,r.json);number=r.json['detection']['id']
        with transaction(self.engine,readonly=True) as c:
            self.assertEqual(c.execute(select(func.count()).select_from(bindings).where(bindings.c.asset_id=='sim',bindings.c.detection_id==number)).scalar(),1)
            before=c.execute(select(func.count()).select_from(jobs)).scalar();self.assertGreater(before,0)
        self.assertEqual(self.client.post('/api/detections',json=data).status_code,200)
        with transaction(self.engine,readonly=True) as c:self.assertEqual(c.execute(select(func.count()).select_from(jobs)).scalar(),before)
    def test_tampered_attribution_is_rejected_before_insertion(self):
        from database.models import Detection
        data=self.signed();data['risk_score']=100;before=Detection.query.count()
        self.assertEqual(self.client.post('/api/detections',json=data).status_code,400)
        self.assertEqual(Detection.query.count(),before)
    def test_failed_ingestion_rolls_back_binding_audit_and_job(self):
        from sqlalchemy import select,func
        from backend.agent.storage import transaction,bindings,audit,jobs
        def counts(c):return [c.execute(select(func.count()).select_from(t)).scalar() for t in (bindings,audit,jobs)]
        with transaction(self.engine,readonly=True) as c:before=counts(c)
        with patch('backend.ingestion.correlate_detection',side_effect=RuntimeError('controlled ingestion failure')):
            self.assertEqual(self.client.post('/api/detections',json=self.signed()).status_code,500)
        with transaction(self.engine,readonly=True) as c:self.assertEqual(counts(c),before)
    def test_no_authorized_evidence_yields_explicit_non_llm_alert(self):
        from sqlalchemy import delete,select
        from backend.agent.storage import transaction,bindings,jobs,decisions,mapping
        from backend.agent.service import enqueue
        from backend.agent.worker import run_once
        with transaction(self.engine) as c:
            c.execute(delete(bindings).where(bindings.c.asset_id=='sim'))
            row=enqueue(c,self.incident_id,'sim','fixture',self.config)
        def forbidden(*args):raise AssertionError('Empty evidence must not be sent to a model.')
        run_once(self.engine,self.config,forbidden)
        with transaction(self.engine,readonly=True) as c:
            job=mapping(c,select(jobs).where(jobs.c.id==row['id']));decision=mapping(c,select(decisions).where(decisions.c.investigation_id==row['id']))
        self.assertEqual(job['status'],'COMPLETE');self.assertEqual(decision['action'],'ALERT')
        self.assertEqual(decision['result']['reasoning_provider']['name'],'deterministic_evidence_guard')
    def test_stage_specific_failure_code_is_persisted_without_provider_text(self):
        from sqlalchemy import select
        from backend.agent.storage import transaction,jobs,mapping
        from backend.agent.service import enqueue
        from backend.agent.worker import run_once
        from backend.agent.errors import InvestigationFailure
        with transaction(self.engine) as c:row=enqueue(c,self.incident_id,'sim','fixture',self.config)
        def fail(*args):raise InvestigationFailure('MODEL_OUTPUT_INCOMPLETE','secret provider text must not persist')
        run_once(self.engine,self.config,fail)
        with transaction(self.engine,readonly=True) as c:state=mapping(c,select(jobs).where(jobs.c.id==row['id']))['state']
        self.assertEqual(state['error']['code'],'MODEL_OUTPUT_INCOMPLETE');self.assertEqual(state['error']['stage'],'analyze_with_groq')
        self.assertNotIn('secret provider text',json.dumps(state))
    def test_worker_reclaims_expired_lease_and_resumes_checkpoint(self):
        from sqlalchemy import select,update
        from backend.agent.storage import transaction,jobs,mapping,stamp
        from backend.agent.service import enqueue
        from backend.agent.tools import get_incident
        from backend.agent.worker import run_once
        import test_agent
        with transaction(self.engine) as c:
            row=enqueue(c,self.incident_id,'sim','fixture',self.config);state=dict(row['state'])
            state.update(incident=get_incident(c,self.incident_id),completed=['receive_incident'])
            c.execute(update(jobs).where(jobs.c.id==row['id']).values(status='RUNNING',state=state,owner=str(uuid4()),attempts=1,lease_until=stamp()-timedelta(seconds=1)))
        self.assertTrue(run_once(self.engine,self.config,test_agent.assessment))
        with transaction(self.engine,readonly=True) as c:recovered=mapping(c,select(jobs).where(jobs.c.id==row['id']))
        self.assertEqual(recovered['status'],'WAITING_APPROVAL');self.assertEqual(recovered['attempts'],2)
    def test_pending_automatic_jobs_coalesce_without_rewriting_running_work(self):
        from database.db import db
        from database.models import Incident
        from sqlalchemy import select
        from backend.agent.storage import transaction,jobs
        for score in (80,90):
            row=db.session.get(Incident,self.incident_id);row.correlation_risk_score=score;db.session.commit()
        with transaction(self.engine,readonly=True) as c:
            rows=c.execute(select(jobs)).mappings().all()
        self.assertEqual(len(rows),2) # one pending job for each authorized asset
        self.assertTrue(all(r['attempts']==0 and r['status']=='PENDING' for r in rows))
    def test_same_auto_bucket_refreshes_pending_snapshot_without_adding_a_job(self):
        from database.db import db
        from database.models import Incident
        from sqlalchemy import select
        from backend.agent.storage import transaction,jobs
        from backend.agent.tools import get_incident,fingerprint
        for score in (81,82):
            row=db.session.get(Incident,self.incident_id);row.correlation_risk_score=score;db.session.commit()
        with transaction(self.engine,readonly=True) as c:
            rows=c.execute(select(jobs)).mappings().all();current=fingerprint(get_incident(c,self.incident_id))
        self.assertEqual(len(rows),2)
        self.assertTrue(all(r['state']['fingerprint']==current for r in rows))
    def test_rate_limit_backoff_is_durable_and_resumes_without_bypassing_validation(self):
        from sqlalchemy import select,update
        from backend.agent.storage import transaction,jobs,mapping,stamp
        from backend.agent.service import enqueue
        from backend.agent.worker import run_once
        import test_agent
        class RateLimitError(Exception):status_code=429
        with transaction(self.engine) as c:row=enqueue(c,self.incident_id,'sim','fixture',self.config)
        def limited(*args):raise RateLimitError('provider text must not persist')
        self.assertTrue(run_once(self.engine,self.config,limited))
        with transaction(self.engine,readonly=True) as c:waiting=mapping(c,select(jobs).where(jobs.c.id==row['id']))
        self.assertEqual(waiting['status'],'PENDING');self.assertEqual(waiting['state']['error']['code'],'GROQ_RATE_LIMITED')
        self.assertFalse(run_once(self.engine,self.config,limited))
        with transaction(self.engine) as c:c.execute(update(jobs).where(jobs.c.id==row['id']).values(lease_until=stamp()-timedelta(seconds=1)))
        self.assertTrue(run_once(self.engine,self.config,test_agent.assessment))
        with transaction(self.engine,readonly=True) as c:recovered=mapping(c,select(jobs).where(jobs.c.id==row['id']))
        self.assertEqual(recovered['status'],'WAITING_APPROVAL');self.assertNotIn('error',recovered['state'])

if __name__=='__main__': unittest.main()
