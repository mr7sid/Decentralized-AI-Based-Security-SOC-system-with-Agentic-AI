"""Human decisions and adapter effects share one transaction and row lock."""
import hashlib
from sqlalchemy import select,insert,update,text
from backend.agent.storage import approvals,decisions,jobs,executions,blocks,mapping,stamp
from backend.agent.service import uid,log
from backend.agent.config import asset_for,digest
from backend.agent.tools import get_incident,fingerprint,evidence,prior,approval_fingerprint
from backend.agent.decisions import policy
from backend.agent.adapters import configured_adapter

class Conflict(ValueError): pass
def locked(c,approval_id):
    row=mapping(c,select(approvals).where(approvals.c.id==approval_id).with_for_update())
    if not row: raise LookupError('Approval not found.')
    return row
def valid(c,row,config):
    if row['expires_at']<=stamp(): raise Conflict('Approval is expired.')
    # Match ingestion's source lock so evidence cannot change during validation
    # and adapter state writes. The target/approval locks still provide idempotency.
    key=int.from_bytes(hashlib.sha256(row['target_ip'].encode()).digest()[:8],'big',signed=True)
    c.execute(text('SELECT pg_advisory_xact_lock(:k)'),{'k':key})
    incident=get_incident(c,row['incident_id']); asset=asset_for(config,row['asset_id'])
    if digest(asset)!=row['asset_digest']: raise Conflict('Approval is stale: asset authorization changed; reinvestigate the current evidence.')
    if approval_fingerprint(c,incident,row['asset_id'])!=row['fingerprint']:
        raise Conflict('Approval is stale: security evidence changed; reinvestigate the current evidence.')
    job=mapping(c,select(jobs).where(jobs.c.id==row['investigation_id']))
    state=dict(job['state'])
    # Only after the authorization hash matches, evaluate current evidence and
    # mutable enforcement state; the historical checkpoint remains untouched.
    state['fingerprint']=fingerprint(incident)
    state.update(evidence(c,state)); state.update(prior(c,state))
    if not policy(state,config)['block_allowed']: raise Conflict('Current deterministic policy does not permit this proposal.')

def decide(c,approval_id,approve,actor,reason,config):
    row=locked(c,approval_id); desired='APPROVED' if approve else 'REJECTED'
    if row['status']==desired:
        if row['expires_at']<=stamp(): raise Conflict('Approval is expired.')
        if row['actor']!=actor or row['reason']!=reason: raise Conflict('Approval was already decided with different analyst data.')
        if approve: valid(c,row,config)
        return row
    if row['status']!='PENDING': raise Conflict('Approval was already decided or executed.')
    valid(c,row,config)
    c.execute(update(approvals).where(approvals.c.id==row['id']).values(status=desired,actor=actor,decided_at=stamp(),reason=reason))
    log(c,row['asset_id'],row['id'],actor,desired,{'reason':reason})
    if not approve: c.execute(update(jobs).where(jobs.c.id==row['investigation_id']).values(status='COMPLETE',updated_at=stamp()))
    return mapping(c,select(approvals).where(approvals.c.id==row['id']))

def execute(c,approval_id,actor,config):
    from backend.agent.block_lifecycle import lock_target,applied
    initial=mapping(c,select(approvals).where(approvals.c.id==approval_id))
    if not initial:raise LookupError('Approval not found.')
    lock_target(c,initial['asset_id'],initial['target_ip'])
    row=locked(c,approval_id)
    existing=mapping(c,select(executions).where(executions.c.approval_id==approval_id))
    if existing and existing['status'] in {'EXECUTED','SIMULATED','VERIFYING'}: return existing
    attempt=(existing['detail'].get('attempt_count',1) if existing else 0)+1
    if attempt>3: raise Conflict('Execution retry budget exhausted; investigate the failure before a new proposal.')
    if row['status']!='APPROVED': raise Conflict('Explicit analyst approval is required before execution.')
    # Serialize distinct approvals for one asset/address as well as duplicates.
    key=int.from_bytes(hashlib.sha256((row['asset_id']+'|'+row['target_ip']).encode()).digest()[:8],'big',signed=True)
    c.execute(text('SELECT pg_advisory_xact_lock(:k)'),{'k':key})
    valid(c,row,config)
    adapter=configured_adapter(asset_for(config,row['asset_id']))
    try:
        with c.begin_nested():
            result=adapter.apply(c,row)
            if not adapter.verify(c,row): raise RuntimeError('Verification failed.')
    except Exception:
        result={'simulated':isinstance(adapter,__import__('backend.agent.adapters',fromlist=['SimulationAdapter']).SimulationAdapter),
                'enforced':False,'error':'ADAPTER_FAILED'}
        status='FAILED'
    else: status='VERIFYING' if asset_for(config,row['asset_id'])['adapter']=='paynova' else 'SIMULATED' if result['simulated'] else 'EXECUTED'
    if status=='VERIFYING':result.update(lifecycle_status='VERIFYING',requested_by=actor)
    result['attempt_count']=attempt
    values=dict(status=status,detail=result,created_at=stamp())
    if existing: c.execute(update(executions).where(executions.c.id==existing['id']).values(**values))
    else: c.execute(insert(executions).values(id=uid(),approval_id=row['id'],asset_id=row['asset_id'],target_ip=row['target_ip'],adapter=asset_for(config,row['asset_id'])['adapter'],**values))
    if status not in {'FAILED','VERIFYING'}:
        c.execute(update(approvals).where(approvals.c.id==row['id']).values(status='EXECUTED'))
        c.execute(update(jobs).where(jobs.c.id==row['investigation_id']).values(status='COMPLETE',updated_at=stamp()))
    log(c,row['asset_id'],row['id'],actor,'EXECUTION_'+status,result)
    if status not in {'FAILED','VERIFYING'}:
        receipt=mapping(c,select(executions).where(executions.c.approval_id==approval_id))
        applied(c,receipt,row,actor)
    return mapping(c,select(executions).where(executions.c.approval_id==approval_id))

def expire(c):
    rows=c.execute(select(approvals).where(approvals.c.status.in_(['PENDING','APPROVED']),approvals.c.expires_at<=stamp()).limit(100).with_for_update(skip_locked=True)).mappings().all()
    for row in rows:
        c.execute(update(approvals).where(approvals.c.id==row['id']).values(status='EXPIRED'))
        c.execute(update(jobs).where(jobs.c.id==row['investigation_id']).values(status='COMPLETE',updated_at=stamp()))
        log(c,row['asset_id'],row['id'],'worker','APPROVAL_EXPIRED')
    rows=c.execute(select(blocks).where(blocks.c.status.in_(['ACTIVE','BLOCK_SIMULATED']),blocks.c.expires_at<=stamp()).limit(100)).mappings().all()
    for row in rows:
        from backend.agent.block_lifecycle import lock_target,expired
        lock_target(c,row['asset_id'],row['target_ip'])
        current=mapping(c,select(blocks).where(blocks.c.id==row['id']).with_for_update())
        if current['status'] in {'ACTIVE','BLOCK_SIMULATED'} and current['expires_at']<=stamp():expired(c,current)

def revoke(c,block_id,actor,reason,config):
    row=mapping(c,select(blocks).where(blocks.c.id==block_id))
    if not row: raise LookupError('Block not found.')
    receipt=mapping(c,select(executions).where(executions.c.approval_id==row['approval_id']))
    if not receipt:raise Conflict('Original enforcement receipt is unavailable; removal cannot be verified safely.')
    from backend.agent.block_lifecycle import unblock
    result,_=unblock(c,receipt['id'],actor,reason)
    if not result['success']:raise RuntimeError('Unblock verification failed.')
    return mapping(c,select(blocks).where(blocks.c.id==row['id']))
