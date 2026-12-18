"""Read-only response projections. No policy decisions, enforcement or migrations."""
from datetime import datetime
from sqlalchemy import select, func, or_, and_
from flask import request
from backend.agent.storage import approvals, jobs, decisions, executions, blocks, audit, mapping, stamp, transaction
from backend.agent.tools import serial, get_incident, approval_fingerprint
from backend.agent.config import digest


def enforcement(c, asset_id, ip):
    b = mapping(c, select(blocks).where(blocks.c.asset_id == asset_id, blocks.c.target_ip == ip))
    now = stamp()
    result = dict(status='NOT_BLOCKED', enforced=False, simulated=False, checked_at=now.isoformat(),
                  asset_id=asset_id, source_ip=ip, record=None, execution=None, verification=None)
    if not b:
        return result
    e = mapping(c, select(executions).where(executions.c.approval_id == b['approval_id']))
    detail = (e or {}).get('detail') or {}
    result.update(record=serial(b), execution=serial(e) if e else None,
                  simulated=bool(e and e['adapter'] == 'simulation'), verification=detail.get('verification'))
    if e and e['status'] == 'FAILED':
        result.update(status='NOT_BLOCKED')
    elif detail.get('lifecycle_status') == 'UNBLOCK_VERIFYING':
        result.update(status='UNBLOCK_VERIFYING', enforced=None)
    elif b['status'] in {'REVOKED', 'UNBLOCKED'}:
        result.update(status='UNBLOCKED', verification=(detail.get('unblock_result') or {}).get('verification'))
    elif b['expires_at'] <= now or b['status'] == 'EXPIRED':
        result.update(status='EXPIRED')
    elif b['status'] == 'BLOCK_SIMULATED':
        result.update(status='BLOCK_SIMULATED')
    elif b['status'] == 'ACTIVE':
        verified = e and e['status'] == 'EXECUTED' and detail.get('enforced') is True
        result.update(status='BLOCK_APPLIED' if verified else 'VERIFYING' if e and e['status'] == 'VERIFYING' else 'UNKNOWN',
                      enforced=True if verified else None)
    else:
        result.update(status='UNKNOWN', enforced=None)
    return result


def relation():
    return approvals.join(jobs, jobs.c.id == approvals.c.investigation_id).outerjoin(
        decisions, decisions.c.investigation_id == jobs.c.id).outerjoin(executions, executions.c.approval_id == approvals.c.id)


def columns():
    return [*approvals.c, jobs.c.status.label('investigation_status'), jobs.c.state.label('checkpoint'),
            decisions.c.action.label('policy_action'), decisions.c.result.label('assessment'), executions.c.id.label('execution_id')]


def present(c, row, config, cache=None, freshness=False):
    row = dict(row)
    state = row.pop('checkpoint') or {}
    result = row.pop('assessment') or {}
    execution_id = row.pop('execution_id')
    row = serial(row)
    row['effective_status'] = 'EXPIRED' if row['status'] in {'PENDING','APPROVED'} and datetime.fromisoformat(row['expires_at']) <= stamp() else row['status']
    row.update(incident=state.get('incident') or {}, analysis=result.get('analysis'), policy=result.get('policy'),
               reasoning_provider=result.get('reasoning_provider'), limitations=result.get('limitations') or [])
    key = (row['asset_id'], row['target_ip'])
    cache = cache if cache is not None else {}
    if key not in cache:
        cache[key] = enforcement(c, *key)
    row['enforcement'] = cache[key]
    execution = mapping(c, select(executions).where(executions.c.id == execution_id)) if execution_id else None
    row['execution'] = serial(execution) if execution else None
    if freshness:
        current = get_incident(c, row['incident_id'])
        row['freshness'] = dict(evidence_matches=approval_fingerprint(c, current, row['asset_id']) == row['fingerprint'],
            asset_matches=digest(config['assets'].get(row['asset_id'])) == row['asset_digest'],
            expired=datetime.fromisoformat(row['expires_at']) <= stamp(), checked_at=stamp().isoformat())
    return row


def register(bp):
    from backend.agent.routes import output, agent_engine, identity, authorize_asset, record_id, config
    from backend.agent.auth import require, AgentError
    from backend.agent.block_routes import pagination, meta

    def scope():
        scopes = identity()[1]['assets']
        asset = request.args.get('asset_id')
        if asset:
            authorize_asset(asset)
            scopes = [asset]
        return scopes

    @bp.get('/response-requests')
    @require()
    def response_list():
        allowed = {'page', 'page_size', 'status', 'asset_id'}
        if set(request.args)-allowed or any(len(request.args.getlist(k)) != 1 for k in request.args):
            raise AgentError('Unsupported or repeated response filters.')
        page, size = pagination()
        where = [approvals.c.asset_id.in_(scope())]
        status = request.args.get('status')
        if status:
            if status not in {'PENDING', 'APPROVED', 'EXECUTED', 'REJECTED', 'EXPIRED'}:
                raise AgentError('Unsupported stored approval status.')
            if status == 'EXPIRED':
                where.append(or_(approvals.c.status == 'EXPIRED',and_(approvals.c.status.in_(['PENDING','APPROVED']),approvals.c.expires_at <= stamp())))
            else:
                where.append(approvals.c.status == status)
                if status in {'PENDING','APPROVED'}:
                    where.append(approvals.c.expires_at > stamp())
        with transaction(agent_engine(), readonly=True) as c:
            total = c.execute(select(func.count()).select_from(approvals).where(*where)).scalar_one()
            rows = c.execute(select(*columns()).select_from(relation()).where(*where).order_by(
                approvals.c.created_at.desc(), approvals.c.id).offset((page-1)*size).limit(size)).mappings().all()
            cache = {}
            items = [present(c, row, config(), cache) for row in rows]
        return output(dict(items=items), pagination=meta(page, size, total))

    @bp.get('/response-requests/summary')
    @require()
    def response_summary():
        if set(request.args)-{'asset_id'} or any(len(request.args.getlist(k)) != 1 for k in request.args):
            raise AgentError('Unsupported summary filters.')
        scopes = scope()
        now = stamp()
        with transaction(agent_engine(), readonly=True) as c:
            counts = dict(c.execute(select(approvals.c.status, func.count()).where(
                approvals.c.asset_id.in_(scopes)).group_by(approvals.c.status)).all())
            pending, approved = [c.execute(select(func.count()).select_from(approvals).where(
                approvals.c.asset_id.in_(scopes), approvals.c.status == value, approvals.c.expires_at > now)).scalar_one()
                for value in ('PENDING', 'APPROVED')]
            expired = c.execute(select(func.count()).select_from(approvals).where(approvals.c.asset_id.in_(scopes),
                or_(approvals.c.status == 'EXPIRED', and_(approvals.c.status.in_(['PENDING','APPROVED']), approvals.c.expires_at <= now)))).scalar_one()
            blocked = c.execute(select(func.count()).select_from(blocks.join(executions, executions.c.approval_id == blocks.c.approval_id)).where(
                blocks.c.asset_id.in_(scopes), blocks.c.status == 'ACTIVE', blocks.c.expires_at > now,
                executions.c.status == 'EXECUTED', executions.c.adapter.in_(['paynova','application_blocklist']),
                executions.c.detail['enforced'].as_boolean() == True,
                executions.c.detail['lifecycle_status'].as_string() == 'ACTIVE')).scalar_one()
            failed = c.execute(select(func.count()).select_from(executions).where(
                executions.c.asset_id.in_(scopes), executions.c.status == 'FAILED')).scalar_one()
        return output(dict(needs_decision=pending, approved_ready=approved, blocked=blocked,
                           rejected=counts.get('REJECTED',0), expired=expired, failed=failed))

    @bp.get('/response-requests/<key>')
    @require()
    def response_detail(key):
        if request.args:
            raise AgentError('Unsupported detail filters.')
        with transaction(agent_engine(), readonly=True) as c:
            row = mapping(c, select(*columns()).select_from(relation()).where(
                approvals.c.id == record_id(key), approvals.c.asset_id.in_(identity()[1]['assets'])))
            if not row:
                raise LookupError('Response request not found in your asset scope.')
            result = present(c, row, config(), freshness=True)
        return output(result)

    @bp.get('/investigations/<key>/audit')
    @require()
    def investigation_audit(key):
        if set(request.args)-{'page','page_size'} or any(len(request.args.getlist(k)) != 1 for k in request.args):
            raise AgentError('Unsupported audit filters.')
        page, size = pagination()
        key = record_id(key)
        with transaction(agent_engine(), readonly=True) as c:
            job = mapping(c, select(jobs).where(jobs.c.id == record_id(key), jobs.c.asset_id.in_(identity()[1]['assets'])))
            if not job:
                raise LookupError('Investigation not found in your asset scope.')
            approval_ids = select(approvals.c.id).where(approvals.c.investigation_id == key)
            execution_ids = select(executions.c.id).where(executions.c.approval_id.in_(approval_ids))
            block_ids = select(blocks.c.id).where(blocks.c.approval_id.in_(approval_ids))
            where = [audit.c.asset_id == job['asset_id'], or_(audit.c.entity_id == key,
                audit.c.entity_id.in_(approval_ids), audit.c.entity_id.in_(execution_ids), audit.c.entity_id.in_(block_ids))]
            total = c.execute(select(func.count()).select_from(audit).where(*where)).scalar_one()
            items = [serial(r) for r in c.execute(select(audit).where(*where).order_by(audit.c.created_at, audit.c.id)
                .offset((page-1)*size).limit(size)).mappings()]
        return output(dict(items=items), pagination=meta(page,size,total))
