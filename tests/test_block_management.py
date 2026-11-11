"""Authenticated lifecycle, adapter verification and concurrent PostgreSQL state."""
import os
import unittest
from uuid import uuid4
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from sqlalchemy import select,func,update
import test_agent as fixtures
from test_idempotency import IdentityCases
from backend.agent.storage import transaction,executions,blocks,audit,stamp,mapping
from backend.agent.executor import decide,execute,expire
from backend.agent.block_lifecycle import unblock
from backend.agent.adapters import is_blocked,is_simulated


@unittest.skipUnless(os.getenv('SOC_TEST_POSTGRES_URL'),'Requires isolated PostgreSQL schemas')
class BlockManagementTests(unittest.TestCase):
    postgres=True
    setUpClass=classmethod(IdentityCases.setUpClass.__func__)
    setUp=fixtures.AgentPostgresTests.setUp
    close_database=IdentityCases.close_database
    queue=fixtures.AgentPostgresTests.queue
    investigate=fixtures.AgentPostgresTests.investigate
    sign_in=fixtures.AgentPostgresTests.sign_in

    def apply(self,asset='sim'):
        _,approval=self.investigate(asset)
        with transaction(self.engine) as c:decide(c,approval['id'],True,'analyst','Reviewed scoped synthetic observations.',self.config)
        with transaction(self.engine) as c:return execute(c,approval['id'],'analyst',self.config)
    def remove(self,key,headers=None,**changes):
        return self.client.post('/api/agent/block-management/'+key+'/unblock',headers=headers or self.sign_in(),json=dict(
            {'reason':'Controlled test completed.','confirmed':True,'request_id':str(uuid4())},**changes))
    def test_simulated_block_and_unblock_are_persistent_verified_and_audited(self):
        receipt=self.apply();headers=self.sign_in()
        listing=self.client.get('/api/agent/block-management?q=8.8.8.8',headers=headers)
        self.assertEqual(listing.status_code,200,listing.json);row=listing.json['data']['items'][0]
        self.assertEqual(row['enforcement_status'],'BLOCK_SIMULATED');self.assertEqual(row['incident_id'],self.incident_id)
        self.assertEqual(row['approved_by'],'analyst');self.assertTrue(row['can_unblock']);self.assertFalse(row['enforced'])
        with transaction(self.engine,readonly=True) as c:self.assertTrue(is_simulated(c,'sim','8.8.8.8'));self.assertFalse(is_blocked(c,'sim','8.8.8.8'))
        response=self.remove(receipt['id'],headers)
        self.assertEqual(response.status_code,200,response.json);self.assertEqual(response.json['data']['record']['status'],'UNBLOCKED')
        self.assertEqual(response.json['data']['record']['unblocked_by'],'analyst')
        with transaction(self.engine,readonly=True) as c:self.assertFalse(is_simulated(c,'sim','8.8.8.8'));self.assertFalse(is_blocked(c,'sim','8.8.8.8'))
        events=self.client.get('/api/agent/block-management/'+receipt['id']+'/history',headers=headers).json['data']['items']
        self.assertIn('BLOCK_SIMULATED',[x['event'] for x in events]);self.assertIn('UNBLOCK_SIMULATED',[x['event'] for x in events])
    def test_confirmation_reason_role_and_asset_scopes_are_required(self):
        receipt=self.apply()
        self.assertEqual(self.client.post('/api/agent/block-management/'+receipt['id']+'/unblock',json={}).status_code,401)
        reader=self.sign_in('reader');self.assertEqual(self.remove(receipt['id'],reader).status_code,403)
        headers=self.sign_in();self.assertEqual(self.remove(receipt['id'],headers,confirmed=False).status_code,400)
        self.assertEqual(self.remove(receipt['id'],headers,reason=' ').status_code,400)
        self.assertEqual(self.remove(receipt['id'],headers,reason='\ud800').status_code,400)
        wrong=self.client.post('/api/agent/block-management/'+receipt['id']+'/unblock',json={'reason':'x','confirmed':True})
        self.assertEqual(wrong.status_code,403)
    def test_failed_verification_preserves_active_state_and_records_failure(self):
        receipt=self.apply();headers=self.sign_in()
        with patch('backend.agent.adapters.SimulationAdapter.verify_removed',return_value=False):response=self.remove(receipt['id'],headers)
        self.assertEqual(response.status_code,502,response.json)
        self.assertEqual(response.json['data']['record']['status'],'ACTIVE')
        with transaction(self.engine,readonly=True) as c:
            self.assertTrue(is_simulated(c,'sim','8.8.8.8'))
            self.assertEqual(c.execute(select(func.count()).select_from(audit).where(audit.c.entity_id==receipt['id'],audit.c.event=='UNBLOCK_FAILED')).scalar(),1)
    def test_repeated_and_concurrent_unblock_executes_adapter_once(self):
        receipt=self.apply();original=__import__('backend.agent.adapters',fromlist=['SimulationAdapter']).SimulationAdapter.revoke;calls=[]
        def count(adapter,*args):calls.append(1);return original(adapter,*args)
        def submit(number):
            with transaction(self.engine) as c:return unblock(c,receipt['id'],'analyst','Concurrency test.',str(uuid4()))
        with patch('backend.agent.adapters.SimulationAdapter.revoke',count),ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(submit,[1,2]))
        self.assertEqual(len(calls),1);self.assertEqual(results[0][0]['id'],results[1][0]['id'])
        with transaction(self.engine,readonly=True) as c:self.assertEqual(c.execute(select(func.count()).select_from(audit).where(audit.c.event=='UNBLOCK_SIMULATED')).scalar(),1)
    def test_removal_uses_recorded_adapter_even_if_asset_configuration_changes(self):
        receipt=self.apply();self.config['assets']['sim'].update(adapter='application_blocklist',authorized=False)
        with patch('backend.agent.adapters.ApplicationBlocklistAdapter.revoke',side_effect=AssertionError('Wrong adapter')):
            with transaction(self.engine) as c:result,_=unblock(c,receipt['id'],'analyst','Disable simulation safely.')
        self.assertTrue(result['simulated']);self.assertEqual(result['status'],'UNBLOCKED')
    def test_lifecycle_and_history_survive_new_connections_and_reblocking(self):
        first=self.apply()
        with transaction(self.engine) as c:unblock(c,first['id'],'analyst','First cycle done.')
        from database.db import db
        from database.models import Incident
        row=db.session.get(Incident,self.incident_id);row.correlation_risk_score=73;db.session.commit()
        second=self.apply()
        with transaction(self.engine) as c:unblock(c,first['id'],'analyst','Old delivery retried.')
        headers=self.sign_in()
        old=self.client.get('/api/agent/block-management/'+first['id'],headers=headers).json['data']
        new=self.client.get('/api/agent/block-management/'+second['id'],headers=headers).json['data']
        self.assertEqual(old['status'],'UNBLOCKED');self.assertEqual(new['status'],'ACTIVE')
        with transaction(self.engine,readonly=True) as c:self.assertTrue(is_simulated(c,'sim','8.8.8.8'))
    def test_old_simulated_unblock_cannot_remove_a_later_application_block(self):
        first=self.apply()
        with transaction(self.engine) as c:unblock(c,first['id'],'analyst','Simulation completed.')
        self.config['assets']['sim']['adapter']='application_blocklist'
        second=self.apply()
        self.assertEqual(second['status'],'EXECUTED')
        with transaction(self.engine) as c:result,duplicate=unblock(c,first['id'],'analyst','Old simulation retry.')
        self.assertTrue(duplicate);self.assertTrue(result['simulated'])
        with transaction(self.engine,readonly=True) as c:self.assertTrue(is_blocked(c,'sim','8.8.8.8'))
    def test_expiry_removes_effective_state_and_is_not_claimed_as_manual_unblock(self):
        receipt=self.apply()
        with transaction(self.engine) as c:c.execute(update(blocks).values(expires_at=stamp()-timedelta(seconds=1)))
        with transaction(self.engine) as c:expire(c)
        row=self.client.get('/api/agent/block-management/'+receipt['id'],headers=self.sign_in()).json['data']
        self.assertEqual(row['status'],'EXPIRED');self.assertFalse(row['can_unblock']);self.assertIsNone(row['unblocked_by'])
    def test_search_filters_pagination_errors_and_legacy_rows(self):
        receipt=self.apply();headers=self.sign_in()
        for query in ['page_size=0','page=0','sort=sql','status=bogus','q='+('a'*201),'page=1&page=2']:
            self.assertEqual(self.client.get('/api/agent/block-management?'+query,headers=headers).status_code,400)
        response=self.client.get('/api/agent/block-management?adapter=simulation&status=ACTIVE&page_size=1',headers=headers)
        self.assertEqual(response.json['meta']['pagination']['total_items'],1)
        self.assertEqual(self.client.get('/api/agent/block-management?q=%25',headers=headers).json['meta']['pagination']['total_items'],0)
        self.assertEqual(self.client.get('/api/agent/block-management/'+str(uuid4()),headers=headers).status_code,404)
    def test_failed_request_replay_and_later_recovery_preserve_all_attempts(self):
        receipt=self.apply();headers=self.sign_in();request=str(uuid4())
        with patch('backend.agent.adapters.SimulationAdapter.verify_removed',return_value=False):
            first=self.remove(receipt['id'],headers,request_id=request)
            repeated=self.remove(receipt['id'],headers,request_id=request)
        self.assertEqual(first.status_code,502);self.assertTrue(repeated.json['data']['duplicate'])
        self.assertEqual(first.json['data']['result']['id'],repeated.json['data']['result']['id'])
        successful=self.remove(receipt['id'],headers)
        self.assertEqual(successful.status_code,200);self.assertEqual(successful.json['data']['record']['status'],'UNBLOCKED')
        events=self.client.get('/api/agent/block-management/'+receipt['id']+'/history?page_size=100',headers=headers).json['data']['items']
        self.assertEqual([e['event'] for e in events].count('UNBLOCK_FAILED'),1)
        self.assertEqual([e['event'] for e in events].count('UNBLOCK_SIMULATED'),1)
    def test_legacy_receipts_without_state_and_orphan_blocks_remain_visible(self):
        from sqlalchemy import insert,delete
        receipt=self.apply()
        with transaction(self.engine) as c:
            c.execute(delete(blocks))
            c.execute(update(executions).where(executions.c.id==receipt['id']).values(detail={'simulated':True,'enforced':False}))
            c.execute(insert(blocks).values(id=str(uuid4()),asset_id='sim',target_ip='1.1.1.1',approval_id=str(uuid4()),status='ACTIVE',expires_at=stamp()+timedelta(minutes=5),updated_at=stamp()))
        listing=self.client.get('/api/agent/block-management',headers=self.sign_in()).json['data']['items']
        self.assertEqual(len(listing),2)
        self.assertTrue(all(not r['can_unblock'] for r in listing))
        self.assertEqual(next(r for r in listing if r['id']==receipt['id'])['status'],'UNKNOWN')
    def test_read_only_views_missing_scopes_and_database_failure(self):
        receipt=self.apply('demo');headers=self.sign_in('reader')
        self.assertEqual(self.client.get('/api/agent/block-management/'+receipt['id'],headers=headers).status_code,404)
        self.assertEqual(self.client.get('/api/agent/block-management?asset_id=demo',headers=headers).status_code,403)
        headers=self.sign_in()
        with transaction(self.engine,readonly=True) as c:before=c.execute(select(func.count()).select_from(audit)).scalar()
        self.client.get('/api/agent/block-management',headers=headers)
        self.client.get('/api/agent/block-management/'+receipt['id']+'/history',headers=headers)
        with transaction(self.engine,readonly=True) as c:self.assertEqual(c.execute(select(func.count()).select_from(audit)).scalar(),before)
        with patch('backend.agent.block_management.listing',side_effect=RuntimeError('controlled private failure')):
            response=self.client.get('/api/agent/block-management',headers=headers)
        self.assertEqual(response.status_code,503);self.assertNotIn('private failure',str(response.json))

if __name__=='__main__':unittest.main()
