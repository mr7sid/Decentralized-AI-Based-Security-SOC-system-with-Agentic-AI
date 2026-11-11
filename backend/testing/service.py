"""Managed service bootstrap: verify test target before application import."""
import argparse
import json
import os
from pathlib import Path
import sys
from sqlalchemy import URL
from backend.testing.safety import clone_target,private_test_schema


def main():
    parser=argparse.ArgumentParser(); parser.add_argument('service',choices=['central','auth','web','network','worker','collector']); parser.add_argument('port',type=int); parser.add_argument('manifest'); args=parser.parse_args()
    clone_target(URL.create('postgresql',host=os.getenv('DB_HOST'),port=int(os.getenv('DB_PORT','0')),database=os.getenv('DB_NAME')))
    clone_target(os.environ['SOC_AGENT_DATABASE_URL'])
    schema=os.getenv('SOC_RUNTIME_SCHEMA','public')
    if schema!='public' and not private_test_schema(schema): raise RuntimeError('Invalid managed test schema.')
    target=Path(args.manifest).resolve(); root=Path(__file__).resolve().parents[2]/'logs'/'managed-soc'
    if root.resolve() not in target.parents: raise RuntimeError('Invalid manifest path.')
    target.write_text(json.dumps({'pid':os.getpid(),'service':args.service,'database':os.environ['DB_NAME'],'schema':schema,'port':args.port}))
    if args.service=='worker':
        from backend.agent.worker import main as run
        sys.argv=['worker'];run();return
    if args.service=='collector':
        import backend.nodes.network.live_collector as collector
        collector.NETWORK_NODE_URL='http://127.0.0.1:'+os.environ['SOC_NETWORK_PORT']+'/api/network-event'
        collector.FlowCollector().start();return
    if args.service=='central':
        from backend.app import app
    else:
        import importlib
        app=importlib.import_module('backend.nodes.'+args.service+'.app').app
        model=importlib.import_module('backend.nodes.'+args.service+'.model')
        attribute={'auth':'AUTH_MODEL','web':'web_model','network':'network_model'}[args.service]
        if getattr(model,attribute,None) is None:raise RuntimeError('Required ML artifact did not load; refusing healthy startup.')
    from werkzeug.serving import run_simple
    run_simple('127.0.0.1',args.port,app,use_reloader=False,threaded=True)

if __name__=='__main__':main()
