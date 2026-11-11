"""Commit desired state, verify actual HTTP behavior, then finalize a receipt.

Persisted VERIFYING states are recovered by the normal worker after a crash.
No successful enforcement claim is made before the TCP probe succeeds.
"""
from sqlalchemy import select, update, text
import hashlib
from backend.agent.storage import transaction, executions, approvals, blocks, jobs, mapping, stamp
from backend.agent.block_lifecycle import lock_target, applied
from backend.agent.service import log
from backend.agent.paynova import probe


def finalize(engine, config, execution_id):
    with transaction(engine) as c:
        initial = mapping(c, select(executions).where(executions.c.id == execution_id))
        if not initial or initial['adapter'] != 'paynova':
            return initial
        # Never occupy the small runtime pool waiting on another verifier: its
        # HTTP probe needs one free connection for PayNova's read-only decision.
        key=int.from_bytes(hashlib.sha256((initial['asset_id']+'|'+initial['target_ip']).encode()).digest()[:8],'big',signed=True)
        if not c.execute(text('SELECT pg_try_advisory_xact_lock(:key)'),{'key':key}).scalar_one():
            return initial
        row = mapping(c, select(executions).where(executions.c.id == execution_id).with_for_update())
        detail = dict(row['detail'])
        removing = detail.get('lifecycle_status') == 'UNBLOCK_VERIFYING'
        if row['status'] != 'VERIFYING' and not removing:
            return row
        material = mapping(c, select(blocks).where(blocks.c.asset_id == row['asset_id'], blocks.c.target_ip == row['target_ip']).with_for_update())
        if not material or material['approval_id'] != row['approval_id']:
            raise RuntimeError('PayNova verification cycle was superseded; refusing to alter another cycle.')
        asset = config['assets'].get(row['asset_id'], {})
        try:
            if material['expires_at'] <= stamp():
                raise RuntimeError('PayNova block expired before verification.')
            proof = probe(asset, row['asset_id'], blocked=not removing)
        except Exception:
            proof = None
        if removing:
            result = dict(detail['pending_unblock'])
            if proof:
                result.update(status='UNBLOCKED', success=True, outcome='UNBLOCK_VERIFIED', enforced=False, state_active=False, verification=proof)
                detail.update(lifecycle_status='UNBLOCKED', unblocked_by=result['actor'], unblocked_at=result['timestamp'], unblock_reason=result['reason'], unblock_result=result)
            else:
                active = material['expires_at'] > stamp()
                c.execute(update(blocks).where(blocks.c.id == material['id']).values(status='ACTIVE' if active else 'EXPIRED', updated_at=stamp()))
                result.update(status='FAILED', success=False, outcome='UNBLOCK_VERIFICATION_FAILED', enforced=active, state_active=active)
                detail['lifecycle_status'] = 'ACTIVE' if active else 'EXPIRED'
            detail.pop('pending_unblock', None)
            detail['unblock_attempts'] = (detail.get('unblock_attempts', []) + [result])[-10:]
            detail['unblock_attempt_count'] = detail.get('unblock_attempt_count', 0) + 1
            c.execute(update(executions).where(executions.c.id == row['id']).values(detail=detail))
            log(c, row['asset_id'], row['id'], result['actor'], 'UNBLOCK_VERIFIED' if proof else 'UNBLOCK_FAILED', result)
        elif proof:
            detail.update(verification=proof, enforced=True)
            c.execute(update(executions).where(executions.c.id == row['id']).values(status='EXECUTED', detail=detail))
            approval = mapping(c, select(approvals).where(approvals.c.id == row['approval_id']).with_for_update())
            c.execute(update(approvals).where(approvals.c.id == approval['id']).values(status='EXECUTED'))
            c.execute(update(jobs).where(jobs.c.id == approval['investigation_id']).values(status='COMPLETE', updated_at=stamp()))
            receipt = mapping(c, select(executions).where(executions.c.id == row['id']))
            applied(c, receipt, approval, detail['requested_by'])
            log(c, row['asset_id'], approval['id'], detail['requested_by'], 'EXECUTION_EXECUTED', detail)
        else:
            # The applied state is not left untracked after a failed probe.
            c.execute(update(blocks).where(blocks.c.id == material['id']).values(status='UNBLOCKED', updated_at=stamp()))
            detail.update(enforced=False, lifecycle_status='FAILED', error='PAYNOVA_HTTP_VERIFICATION_FAILED')
            c.execute(update(executions).where(executions.c.id == row['id']).values(status='FAILED', detail=detail))
            log(c, row['asset_id'], row['approval_id'], detail['requested_by'], 'EXECUTION_FAILED', detail)
        return mapping(c, select(executions).where(executions.c.id == row['id']))


def recover(engine, config):
    with transaction(engine, readonly=True) as c:
        rows = c.execute(select(executions.c.id).where(executions.c.adapter == 'paynova',
            (executions.c.status == 'VERIFYING') | (executions.c.detail['lifecycle_status'].as_string() == 'UNBLOCK_VERIFYING')).limit(10)).scalars().all()
    for key in rows:
        finalize(engine, config, key)
