"""Read-only, paginated lifecycle views. No reconstructed or deleted history."""
from datetime import datetime,timezone
from sqlalchemy import select,func,case,cast,String,DateTime,literal,JSON,union_all,or_,and_
from backend.agent.storage import executions,blocks,approvals,jobs,decisions,audit,stamp,mapping
from backend.agent.tools import serial


def relation():
    e,b,a,j,d=executions,blocks,approvals,jobs,decisions
    current=and_(b.c.approval_id==e.c.approval_id,b.c.asset_id==e.c.asset_id,b.c.target_ip==e.c.target_ip)
    joined=e.outerjoin(b,current).outerjoin(a,a.c.id==e.c.approval_id).outerjoin(j,j.c.id==a.c.investigation_id).outerjoin(d,d.c.investigation_id==a.c.investigation_id)
    snapshot=e.c.detail['lifecycle_status'].as_string()
    expires=func.coalesce(b.c.expires_at,cast(e.c.detail['expires_at'].as_string(),DateTime(timezone=True)))
    status=case((e.c.status=='FAILED','FAILED'),(e.c.status=='VERIFYING','VERIFYING'),(snapshot=='UNBLOCK_VERIFYING','UNBLOCK_VERIFYING'),(snapshot=='UNBLOCKED','UNBLOCKED'),
        (or_(snapshot=='EXPIRED',expires<=stamp()),'EXPIRED'),
        (b.c.status.in_(['REVOKED','UNBLOCKED']),'UNBLOCKED'),
        (b.c.status.in_(['ACTIVE','BLOCK_SIMULATED']),'ACTIVE'),
        (snapshot=='ACTIVE','SUPERSEDED'),else_='UNKNOWN')
    columns=[e.c.id,literal('execution').label('record_type'),e.c.asset_id,e.c.target_ip,e.c.adapter,status.label('status'),
        e.c.created_at,e.c.approval_id,e.c.detail,b.c.id.label('current_block_id'),expires.label('expires_at'),
        a.c.incident_id,a.c.investigation_id,a.c.actor.label('approved_by'),a.c.decided_at.label('approved_at'),a.c.reason.label('approval_reason'),
        d.c.result['analysis']['recommended_action'].as_string().label('recommendation'),d.c.action.label('policy_action'),
        j.c.state['incident'].label('incident_snapshot')]
    main=select(*columns).select_from(joined)
    # Orphan legacy materialized rows remain visible, but no adapter is guessed.
    orphan=select(b.c.id,literal('legacy_block'),b.c.asset_id,b.c.target_ip,literal('unknown'),
        case((b.c.status.in_(['REVOKED','UNBLOCKED']),'UNBLOCKED'),(b.c.expires_at<=stamp(),'EXPIRED'),
             (b.c.status.in_(['ACTIVE','BLOCK_SIMULATED']),'ACTIVE'),else_='UNKNOWN'),
        b.c.updated_at,b.c.approval_id,literal(None,type_=JSON),b.c.id,b.c.expires_at,
        a.c.incident_id,a.c.investigation_id,a.c.actor,a.c.decided_at,a.c.reason,
        d.c.result['analysis']['recommended_action'].as_string(),d.c.action,j.c.state['incident']).select_from(
            b.outerjoin(e,current).outerjoin(a,a.c.id==b.c.approval_id).outerjoin(j,j.c.id==a.c.investigation_id).outerjoin(d,d.c.investigation_id==a.c.investigation_id)).where(e.c.id.is_(None))
    return union_all(main,orphan).subquery('block_records')


def present(row):
    r=dict(row);detail=r.pop('detail') or {};incident=r.pop('incident_snapshot') or {}
    r=serial(r);r['source_ip']=r.pop('target_ip');r['attack_types']=incident.get('attack_types') or []
    r['simulated']=r['adapter']=='simulation'
    r['enforcement_status']=('UNBLOCK_SIMULATED' if r['simulated'] else 'UNBLOCK_VERIFIED') if r['status']=='UNBLOCKED' else \
        ('BLOCK_SIMULATED' if r['simulated'] else 'BLOCK_APPLIED' if r['adapter']=='paynova' else 'BLOCK_ENFORCED') if r['status']=='ACTIVE' and r['adapter']!='unknown' else 'EXECUTION_FAILED' if r['status']=='FAILED' else r['status']
    r['enforced']=r['status']=='ACTIVE' and r['adapter'] in {'application_blocklist','paynova'}
    r['can_unblock']=r['record_type']=='execution' and r['status']=='ACTIVE' and r['current_block_id'] is not None and r['adapter'] in {'simulation','application_blocklist','paynova'}
    r.update(applied_by=detail.get('applied_by'),applied_at=detail.get('applied_at'),
        unblocked_by=detail.get('unblocked_by'),unblocked_at=detail.get('unblocked_at'),unblock_reason=detail.get('unblock_reason'),
        last_unblock_attempt=(detail.get('unblock_attempts') or [None])[-1])
    r['verification']=detail.get('verification')
    r['unblock_result']=detail.get('unblock_result')
    r['execution_detail']=detail
    r['legacy_notice']=('Original adapter or lifecycle outcome was not recorded. No enforcement action is inferred.'
        if r['adapter']=='unknown' or r['status'] in {'UNKNOWN','SUPERSEDED'} else None)
    return r


def get(c,key,scopes):
    view=relation();row=mapping(c,select(view).where(view.c.id==key,view.c.asset_id.in_(scopes)))
    if not row:raise LookupError('Block lifecycle not found in your asset scope.')
    return present(row)


def history(c,record,page,size):
    ids=[record['id']]+[record[k] for k in ('approval_id','investigation_id') if record.get(k)]
    where=[audit.c.asset_id==record['asset_id'],or_(audit.c.entity_id.in_(ids),
        and_(audit.c.entity_id==record.get('current_block_id'),audit.c.created_at>=datetime.fromisoformat(record['created_at'])))]
    count=c.execute(select(func.count()).select_from(audit).where(*where)).scalar_one()
    rows=[serial(r) for r in c.execute(select(audit).where(*where).order_by(audit.c.created_at.desc(),audit.c.id.desc()).offset((page-1)*size).limit(size)).mappings()]
    return rows,count


def listing(c,scopes,params):
    view=relation();where=[view.c.asset_id.in_(scopes)]
    for name in ('asset_id','status','adapter','approval_id'):
        if params.get(name):where.append(view.c[name]==params[name])
    if params.get('q'):
        text=params['q'];text=text[4:] if text.upper().startswith('INC-') and text[4:].isdigit() else text
        escaped='%'+text.replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%'
        where.append(or_(*[column.ilike(escaped,escape='\\') for column in [view.c.target_ip,view.c.asset_id,
            view.c.approval_reason,cast(view.c.incident_id,String),cast(view.c.incident_snapshot,String)]]))
    for name,operator in [('from',lambda x,y:x>=y),('to',lambda x,y:x<y)]:
        if params.get(name):where.append(operator(view.c.created_at,params[name]))
    total=c.execute(select(func.count()).select_from(view).where(*where)).scalar_one()
    field={'created_at':view.c.created_at,'source_ip':view.c.target_ip,'asset_id':view.c.asset_id,'status':view.c.status}[params['sort']]
    order=field.asc() if params['order']=='asc' else field.desc()
    rows=[present(r) for r in c.execute(select(view).where(*where).order_by(order,view.c.id).offset((params['page']-1)*params['page_size']).limit(params['page_size'])).mappings()]
    return rows,total
