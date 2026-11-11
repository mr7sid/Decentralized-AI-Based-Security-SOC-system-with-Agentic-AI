"""Authenticated block management; writes use existing enforcer authorization."""
from datetime import datetime,timezone
from flask import request,jsonify
from backend.agent.routes import bp,output,body,reason,record_id,identity,authorize_asset,agent_engine
from backend.agent.auth import require,AgentError
from backend.agent.storage import transaction
from backend.agent import block_management as views
from backend.agent.block_lifecycle import unblock


def pagination():
    try:page=int(request.args.get('page',1));size=int(request.args.get('page_size',25))
    except ValueError:raise AgentError('Invalid pagination.')
    if not 1<=page<=10000 or not 1<=size<=100:raise AgentError('Pagination is out of bounds.')
    return page,size


def meta(page,size,total):return dict(page=page,page_size=size,total_items=total,total_pages=(total+size-1)//size)


@bp.get('/block-management')
@require()
def block_list():
    allowed={'page','page_size','q','asset_id','status','adapter','approval_id','from','to','sort','order'}
    if set(request.args)-allowed or any(len(request.args.getlist(k))!=1 for k in request.args):raise AgentError('Unsupported or repeated filters.')
    page,size=pagination();params=dict(request.args,page=page,page_size=size,sort=request.args.get('sort','created_at'),order=request.args.get('order','desc'))
    if params['sort'] not in {'created_at','source_ip','asset_id','status'} or params['order'] not in {'asc','desc'}:raise AgentError('Unsupported sort.')
    if len(params.get('q',''))>200:raise AgentError('Search is limited to 200 characters.')
    if params.get('status') and params['status'] not in {'ACTIVE','UNBLOCKED','EXPIRED','FAILED','UNKNOWN','SUPERSEDED','VERIFYING','UNBLOCK_VERIFYING'}:raise AgentError('Invalid lifecycle status.')
    if params.get('adapter') and params['adapter'] not in {'simulation','application_blocklist','paynova','unknown'}:raise AgentError('Invalid adapter filter.')
    if params.get('asset_id'):authorize_asset(params['asset_id'])
    if params.get('approval_id'):params['approval_id']=record_id(params['approval_id'])
    for name in ('from','to'):
        if params.get(name):
            try:dt=datetime.fromisoformat(params[name].replace('Z','+00:00'))
            except ValueError:raise AgentError('Use an ISO-8601 UTC timestamp.')
            if dt.tzinfo is None:raise AgentError('Timestamp timezone is required.')
            params[name]=dt.astimezone(timezone.utc)
    if params.get('from') and params.get('to') and params['from']>=params['to']:raise AgentError('Date range must increase.')
    with transaction(agent_engine(),readonly=True) as c:rows,total=views.listing(c,identity()[1]['assets'],params)
    return output(dict(items=rows),pagination=meta(page,size,total))


@bp.get('/block-management/<key>')
@require()
def block_detail(key):
    if request.args:raise AgentError('Unsupported detail parameters.')
    with transaction(agent_engine(),readonly=True) as c:row=views.get(c,record_id(key),identity()[1]['assets'])
    return output(row)


@bp.get('/block-management/<key>/history')
@require()
def block_history(key):
    if set(request.args)-{'page','page_size'} or any(len(request.args.getlist(k))!=1 for k in request.args):raise AgentError('Unsupported history filters.')
    page,size=pagination()
    with transaction(agent_engine(),readonly=True) as c:
        row=views.get(c,record_id(key),identity()[1]['assets']);events,total=views.history(c,row,page,size)
    return output(dict(items=events),pagination=meta(page,size,total))


@bp.post('/block-management/<key>/unblock')
@require('enforcer')
def block_unblock(key):
    payload=body({'reason','confirmed','request_id'})
    if payload.get('confirmed') is not True:raise AgentError('Explicit unblock confirmation is required.')
    explanation=reason(payload.get('reason'));request_id=record_id(payload['request_id']) if 'request_id' in payload else None
    with transaction(agent_engine()) as c:
        row=views.get(c,record_id(key),identity()[1]['assets'])
        result,duplicate=unblock(c,row['id'],identity()[0],explanation,request_id)
        current=views.get(c,row['id'],identity()[1]['assets'])
    if result['status']=='VERIFYING':
        from backend.agent.paynova_recovery import finalize
        from backend.agent.routes import config
        receipt=finalize(agent_engine(),config(),row['id'])
        result=receipt['detail'].get('pending_unblock') or receipt['detail'].get('unblock_result') or receipt['detail']['unblock_attempts'][-1]
        with transaction(agent_engine(),readonly=True) as c:current=views.get(c,row['id'],identity()[1]['assets'])
    if result['status']=='VERIFYING':return output(dict(record=current,result=result,duplicate=duplicate),202)
    if not result['success']:
        return jsonify(data=dict(record=current,result=result,duplicate=duplicate),meta={},error=dict(code='UNBLOCK_FAILED',
            message='Unblock verification failed. Enforcement state is unchanged; the attempt is recorded in history.')),502
    return output(dict(record=current,result=result,duplicate=duplicate))
