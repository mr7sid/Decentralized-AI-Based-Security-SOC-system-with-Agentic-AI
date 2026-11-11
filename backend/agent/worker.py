"""Bounded one-job worker. Durable queue; no thread inside detection ingestion."""
import argparse
import os
import time
from datetime import timedelta
from uuid import uuid4
from sqlalchemy import select,update,insert,and_,or_,func
from backend.agent.storage import transaction,jobs,approvals,mapping,stamp
from backend.agent.service import enqueue,log
from backend.agent.executor import expire

def write_heartbeat(target,payload):
    """Windows readers/AV can briefly deny atomic replacement; do not kill jobs."""
    import json
    temporary=target.with_suffix('.tmp')
    try:
        temporary.write_text(json.dumps(payload))
        for attempt in range(6):
            try:temporary.replace(target);return True
            except PermissionError:time.sleep(.05)
    except OSError:pass
    return False # The launcher will truthfully fail readiness if this persists.

def run_once(engine,config,reasoner=None):
    from backend.agent.paynova_recovery import recover
    recover(engine,config)
    owner=str(uuid4())
    with transaction(engine) as c:
        expire(c)
        cooldown=c.execute(select(func.max(jobs.c.lease_until)).where(jobs.c.status.in_(['PENDING','FAILED']),
            jobs.c.lease_until>stamp(),jobs.c.state['error']['code'].as_string()=='GROQ_RATE_LIMITED')).scalar()
        if cooldown:return False
        exhausted=c.execute(select(jobs).where(jobs.c.status=='RUNNING',jobs.c.lease_until<stamp(),jobs.c.attempts>=3).limit(100).with_for_update(skip_locked=True)).mappings().all()
        for item in exhausted:
            c.execute(update(jobs).where(jobs.c.id==item['id']).values(status='FAILED',owner=None,lease_until=None,updated_at=stamp()))
            log(c,item['asset_id'],item['id'],'worker','RETRY_BUDGET_EXHAUSTED')
        ready_pending=and_(jobs.c.status=='PENDING',or_(jobs.c.lease_until.is_(None),jobs.c.lease_until<=stamp()))
        row=mapping(c,select(jobs).where(or_(ready_pending,and_(jobs.c.status=='RUNNING',jobs.c.lease_until<stamp())),jobs.c.attempts<3).order_by(jobs.c.created_at).limit(1).with_for_update(skip_locked=True))
        if not row: return False
        c.execute(update(jobs).where(jobs.c.id==row['id']).values(status='RUNNING',owner=owner,lease_until=stamp()+timedelta(seconds=120),attempts=row['attempts']+1,updated_at=stamp()))
    try:
        from backend.agent.graph import build_graph
        from langsmith import tracing_context
        with tracing_context(enabled=False):
            result=build_graph(engine,config,row['id'],owner,reasoner).invoke(row['state'])
        status='WAITING_APPROVAL' if result['action']=='REQUEST_BLOCK' else 'COMPLETE'
        error=None
    except Exception as exc:
        status='FAILED'
        from backend.agent.errors import report
        with transaction(engine,readonly=True) as c:
            checkpoint=mapping(c,select(jobs.c.state).where(jobs.c.id==row['id']))
        error=report(exc,checkpoint['state'].get('completed',[]))
    with transaction(engine) as c:
        current=mapping(c,select(jobs).where(jobs.c.id==row['id']).with_for_update())
        if current['owner']!=owner: return True
        terminal=mapping(c,select(approvals.c.status).where(approvals.c.investigation_id==row['id']))
        if terminal and terminal['status'] in {'REJECTED','EXPIRED','EXECUTED'}: status='COMPLETE'
        state=dict(current['state'])
        retry_at=None
        if error:
            transient=(not terminal and error['code'] in {'GROQ_RATE_LIMITED','GROQ_TIMEOUT','GROQ_UNREACHABLE','GROQ_SERVICE_UNAVAILABLE'})
            if transient:
                seconds=60 if error['code']=='GROQ_RATE_LIMITED' else 20
                retry_at=stamp()+timedelta(seconds=seconds)
                error['retry_at']=retry_at.isoformat()
                if current['attempts']<3:status='PENDING'
            state['error']=error
        else: state.pop('error',None)
        c.execute(update(jobs).where(jobs.c.id==row['id']).values(status=status,state=state,lease_until=retry_at,owner=None,updated_at=stamp()))
        log(c,row['asset_id'],row['id'],'worker','INVESTIGATION_'+status,{'error':error} if error else None)
    return True

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--once',action='store_true'); args=parser.parse_args()
    # CLI does not import Flask app or load dotenv.
    from sqlalchemy import create_engine
    from backend.agent.config import load_settings
    if os.getenv('AGENT_ENABLED')!='1': raise SystemExit('Set AGENT_ENABLED=1 explicitly.')
    url=os.environ.get('SOC_AGENT_DATABASE_URL')
    if not url: raise SystemExit('Explicit SOC_AGENT_DATABASE_URL required.')
    config=load_settings()
    engine=create_engine(url,connect_args={'connect_timeout':3},pool_size=2,max_overflow=0)
    try:
        while True:
            run_once(engine,config)
            heartbeat=os.getenv('SOC_WORKER_HEARTBEAT')
            if heartbeat:
                import json
                from pathlib import Path
                target=Path(heartbeat).resolve(); root=Path(__file__).resolve().parents[2]/'logs'/'managed-soc'
                if root.resolve() not in target.parents: raise RuntimeError('Invalid worker heartbeat location.')
                write_heartbeat(target,{'pid':os.getpid(),'database':engine.url.database,'checked_at':time.time()})
            if args.once: break
            time.sleep(2)
    except KeyboardInterrupt: pass
    finally: engine.dispose()
if __name__=='__main__': main()
