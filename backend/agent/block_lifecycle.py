"""Durable, per-execution block cycles using existing JSON and append-only audit."""
import hashlib
from sqlalchemy import select,update,text
from backend.agent.storage import blocks,executions,approvals,audit,mapping,stamp
from backend.agent.service import log,uid
from backend.agent.adapters import SimulationAdapter,ApplicationBlocklistAdapter,PayNovaAdapter
from backend.agent.executor import Conflict


def lock_target(c,asset,ip):
    key=int.from_bytes(hashlib.sha256((asset+'|'+ip).encode()).digest()[:8],'big',signed=True)
    c.execute(text('SELECT pg_advisory_xact_lock(:k)'),{'k':key})


def applied(c,receipt,approval,actor):
    row=mapping(c,select(blocks).where(blocks.c.approval_id==approval['id'],blocks.c.asset_id==approval['asset_id']))
    if not row:raise RuntimeError('Verified adapter did not persist its scoped enforcement state.')
    detail=dict(receipt['detail']);detail.update(block_id=row['id'],lifecycle_status='ACTIVE',
        block_status='BLOCK_SIMULATED' if receipt['adapter']=='simulation' else 'BLOCK_APPLIED' if receipt['adapter']=='paynova' else 'BLOCK_ENFORCED',
        applied_at=stamp().isoformat(),applied_by=actor,expires_at=row['expires_at'].isoformat(),unblock_attempts=[])
    c.execute(update(executions).where(executions.c.id==receipt['id']).values(detail=detail))
    log(c,row['asset_id'],receipt['id'],actor,detail['block_status'],{'approval_id':approval['id'],'incident_id':approval['incident_id'],
        'block_id':row['id'],'target_ip':row['target_ip'],'adapter':receipt['adapter'],'simulated':detail['simulated'],
        'reason':approval['reason'],'expires_at':detail['expires_at']})


def expired(c,row,actor='worker'):
    c.execute(update(blocks).where(blocks.c.id==row['id']).values(status='EXPIRED',updated_at=stamp()))
    receipt=mapping(c,select(executions).where(executions.c.approval_id==row['approval_id']).with_for_update())
    if receipt:
        detail=dict(receipt['detail']);detail.update(lifecycle_status='EXPIRED',expired_at=row['expires_at'].isoformat())
        c.execute(update(executions).where(executions.c.id==receipt['id']).values(detail=detail))
    log(c,row['asset_id'],receipt['id'] if receipt else row['id'],actor,'BLOCK_EXPIRED',
        {'target_ip':row['target_ip'],'approval_id':row['approval_id'],'adapter':receipt['adapter'] if receipt else None})


def unblock(c,execution_id,actor,reason,request_id=None):
    initial=mapping(c,select(executions).where(executions.c.id==execution_id))
    if not initial:raise LookupError('Block lifecycle not found.')
    lock_target(c,initial['asset_id'],initial['target_ip'])
    receipt=mapping(c,select(executions).where(executions.c.id==execution_id).with_for_update())
    if receipt['status'] not in {'SIMULATED','EXECUTED'}:raise Conflict('No successful block execution exists for this record.')
    detail=dict(receipt['detail']);attempts=list(detail.get('unblock_attempts',[]))
    if request_id:
        previous=mapping(c,select(audit.c.detail).where(audit.c.asset_id==receipt['asset_id'],audit.c.entity_id==execution_id,
            audit.c.event.in_(['UNBLOCK_FAILED','UNBLOCK_SIMULATED','UNBLOCK_VERIFIED']),audit.c.detail['request_id'].as_string()==request_id).limit(1))
        if previous:
            previous=previous['detail']
            if previous['actor']!=actor or previous['reason']!=reason:raise Conflict('Unblock request ID was reused with conflicting analyst data.')
            return previous,True
    if detail.get('lifecycle_status')=='UNBLOCKED':return detail['unblock_result'],True
    if detail.get('lifecycle_status')=='UNBLOCK_VERIFYING':
        pending=detail['pending_unblock']
        if request_id and pending['request_id']==request_id and (pending['actor']!=actor or pending['reason']!=reason):raise Conflict('Unblock request ID was reused with conflicting analyst data.')
        return pending,True
    row=mapping(c,select(blocks).where(blocks.c.asset_id==receipt['asset_id'],blocks.c.target_ip==receipt['target_ip']).with_for_update())
    if not row or row['approval_id']!=receipt['approval_id']:raise Conflict('This is not the current enforcement cycle. No adapter was called.')
    if row['status'] in {'EXPIRED','REVOKED','UNBLOCKED'}:
        return {'status':row['status'],'success':True,'outcome':'ALREADY_INACTIVE','adapter':receipt['adapter']},True
    if row['expires_at']<=stamp():
        expired(c,row,'expiry-check')
        return {'status':'EXPIRED','success':True,'outcome':'ALREADY_EXPIRED','adapter':receipt['adapter']},True
    expected='BLOCK_SIMULATED' if receipt['adapter']=='simulation' else 'ACTIVE'
    if row['status']!=expected:raise Conflict('Stored adapter and current enforcement state disagree.')
    # Removal uses the original stored mechanism, even if current asset config
    # was disabled/changed. It can only remove this known, locked cycle.
    adapters={'simulation':SimulationAdapter,'application_blocklist':ApplicationBlocklistAdapter,'paynova':PayNovaAdapter}
    if receipt['adapter'] not in adapters:raise Conflict('Original enforcement adapter is unavailable; no removal was attempted.')
    adapter=adapters[receipt['adapter']]()
    result={'id':uid(),'request_id':request_id or uid(),'actor':actor,'reason':reason,'timestamp':stamp().isoformat(),
            'adapter':receipt['adapter'],'simulated':receipt['adapter']=='simulation','enforced':False}
    try:
        with c.begin_nested():
            adapter.revoke(c,row['asset_id'],row['target_ip'])
            if not adapter.verify_removed(c,row['asset_id'],row['target_ip']):raise RuntimeError('Removal verification failed.')
    except Exception:
        result.update(status='FAILED',success=False,outcome='UNBLOCK_VERIFICATION_FAILED')
        from backend.agent.adapters import is_blocked,is_simulated
        result['enforced']=is_blocked(c,row['asset_id'],row['target_ip']) if not result['simulated'] else False
        result['state_active']=is_simulated(c,row['asset_id'],row['target_ip']) if result['simulated'] else result['enforced']
        event='UNBLOCK_FAILED'
    else:
        if receipt['adapter']=='paynova':
            result.update(status='VERIFYING',success=None,outcome='UNBLOCK_VERIFYING',state_active=None)
            detail.update(lifecycle_status='UNBLOCK_VERIFYING',pending_unblock=result)
            c.execute(update(executions).where(executions.c.id==execution_id).values(detail=detail))
            log(c,row['asset_id'],execution_id,actor,'UNBLOCK_REQUESTED',result)
            return result,False
        result.update(status='UNBLOCKED',success=True,state_active=False,outcome='UNBLOCK_SIMULATED' if result['simulated'] else 'UNBLOCK_VERIFIED')
        detail.update(lifecycle_status='UNBLOCKED',unblocked_by=actor,unblocked_at=result['timestamp'],unblock_reason=reason,unblock_result=result)
        event=result['outcome']
    attempts.append(result);detail['unblock_attempts']=attempts[-10:]
    detail['unblock_attempt_count']=detail.get('unblock_attempt_count',0)+1
    c.execute(update(executions).where(executions.c.id==execution_id).values(detail=detail))
    log(c,row['asset_id'],execution_id,actor,event,result)
    return result,False
