"""Test-only process crash/recovery with injected reasoning. No live Groq calls."""
import argparse
import os
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'logs'/'agent_dependencies')]


def main():
    p=argparse.ArgumentParser();p.add_argument('--crash-before-reasoning',action='store_true');args=p.parse_args()
    from backend.testing.safety import clone_target,private_test_schema
    from sqlalchemy import create_engine,text
    from backend.agent.storage import transaction
    schema=os.getenv('SOC_RUNTIME_SCHEMA')
    if not private_test_schema(schema) or not schema.startswith('soc_demo_'):raise SystemExit('Private demo schema required.')
    clone_target(os.environ['SOC_AGENT_DATABASE_URL'])
    from backend.agent.config import load_settings
    from backend.agent.worker import run_once
    def reasoner(state,config):
        if args.crash_before_reasoning:os._exit(37) # Controlled crash after four committed checkpoints.
        return {'recommended_action':'REQUEST_BLOCK','reasoning':'Synthetic process-recovery test: scoped observations need human review.',
            'supporting_detection_ids':[r['id'] for r in state['evidence']],'confidence':.8,'uncertainty':'Injected test reasoning; simulation adapter only.'}
    engine=create_engine(os.environ['SOC_AGENT_DATABASE_URL'],connect_args={'options':'-csearch_path='+schema,'connect_timeout':3})
    try:
        with transaction(engine,readonly=True) as c:
            if c.execute(text('SELECT current_schema()')).scalar()!=schema:raise RuntimeError('Schema mismatch.')
        config=load_settings()
        if any(a.get('adapter')!='simulation' for a in config['assets'].values()):raise RuntimeError('Only simulation assets permitted.')
        return 0 if run_once(engine,config,reasoner) else 1
    finally:engine.dispose()

if __name__=='__main__':raise SystemExit(main())
