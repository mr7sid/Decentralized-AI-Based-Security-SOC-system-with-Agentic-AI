"""Managed frontend origins, readiness and unchanged local auth boundaries."""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from flask import Flask
from backend.testing import managed
from backend.agent.storage import CLONE
from backend.agent.auth import local_guard,AgentError


class ManagedLoginOriginTests(unittest.TestCase):
    def test_both_frontend_names_are_explicitly_allowed_only_at_managed_port(self):
        args=SimpleNamespace(manual_only=True,schema='',base_port=5500,frontend_port=5510)
        with patch('dotenv.dotenv_values',return_value={}),patch.dict('os.environ',{'SOC_AGENT_DATABASE_URL':f'postgresql://test@127.0.0.1:5432/{CLONE}'},clear=True):
            values,ports=managed.environment(args)
        self.assertEqual(values['DASHBOARD_FRONTEND_ORIGINS'].split(','),['http://127.0.0.1:5510','http://localhost:5510'])
        self.assertEqual(values['VITE_SOC_BACKEND_PORT'],'5500')
        self.assertEqual(values['DB_NAME'],CLONE)
    def test_readiness_includes_real_backend_acceptance_of_both_origins(self):
        import time
        with tempfile.TemporaryDirectory() as folder:
            directory=Path(folder);state=dict(database=CLONE,ports=dict(central=5500,auth=5502,web=5503,network=5504,frontend=5510),run_id='unit',processes=[])
            (directory/'worker-unit.heartbeat.json').write_text(json.dumps(dict(database=CLONE,checked_at=time.time())))
            def get(url,**kwargs):
                denied=kwargs.get('headers',{}).get('Origin')=='http://localhost:5510'
                return SimpleNamespace(status_code=403 if denied else 200,json=lambda:dict(status='ready',data=dict(enabled=True,authentication_configured=True,authenticated=False)))
            with patch('requests.Session.get',side_effect=get):checks=managed.readiness(state,directory)
            self.assertIn('frontend_origins',checks)
            self.assertFalse(checks['frontend_origins'])
    def test_other_ports_foreign_null_origins_and_nonlocal_peers_remain_denied(self):
        app=Flask('origin-unit');app.config['DASHBOARD_FRONTEND_ORIGINS']=('http://127.0.0.1:5173','http://localhost:5173')
        for origin in app.config['DASHBOARD_FRONTEND_ORIGINS']:
            with app.test_request_context('/',base_url='http://127.0.0.1:5000',headers={'Origin':origin},environ_overrides={'REMOTE_ADDR':'127.0.0.1'}):local_guard()
        for origin in ['http://localhost:5174','http://evil.example:5173','null','http://localhost.attacker.invalid:5173','http://user@localhost:5173','http://localhost:5173/path']:
            with app.test_request_context('/',base_url='http://127.0.0.1:5000',headers={'Origin':origin},environ_overrides={'REMOTE_ADDR':'127.0.0.1'}):
                with self.assertRaises(AgentError) as denied:local_guard()
                self.assertEqual(denied.exception.code,'ORIGIN_DENIED')
        with app.test_request_context('/',base_url='http://127.0.0.1:5000',headers={'Origin':'http://localhost:5173'},environ_overrides={'REMOTE_ADDR':'192.0.2.1'}):
            with self.assertRaises(AgentError) as denied:local_guard()
            self.assertEqual(denied.exception.code,'LOCAL_ONLY')
