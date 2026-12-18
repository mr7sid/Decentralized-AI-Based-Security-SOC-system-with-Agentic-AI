import secrets
from datetime import timedelta
from uuid import UUID
from flask import Blueprint,current_app,request,jsonify,session
from sqlalchemy import select,update,func
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.exceptions import HTTPException
from database.db import db
from backend.agent.storage import transaction,guard_url,jobs,decisions,approvals,executions,blocks,audit,bindings,mapping,stamp
from backend.agent.config import load_settings
from backend.agent.auth import AgentError,local_guard,require,identity,authorize_asset,login
from backend.agent.service import enqueue,bind,log
from backend.agent.tools import serial,get_incident,fingerprint
from backend.agent.executor import decide,execute,revoke,Conflict

bp=Blueprint('agent',__name__,url_prefix='/api/agent')
def agent_engine():
    guard_url(db.engine.url)
    return current_app.extensions.get('agent_engine',db.engine)

def output(data,status=200,**meta): return jsonify(data=data,meta={'generated_at':stamp().isoformat(),**meta}),status
def config(): return current_app.config['AGENT_SETTINGS']
def body(allowed=None):
    value=request.get_json(silent=True)
    if not isinstance(value,dict): raise AgentError('JSON object required.')
    if allowed is not None and set(value)-set(allowed): raise AgentError('Unsupported request fields.')
    return value
def record_id(value):
    try: return str(UUID(value))
    except (ValueError,TypeError): raise AgentError('Valid record UUID required.')
def reason(value):
    if not isinstance(value,str) or not 1<=len(value.strip())<=2000 or '\x00' in value: raise AgentError('A reason of 1–2000 characters is required.')
    try:value.encode('utf-8')
    except UnicodeEncodeError:raise AgentError('Reason must contain valid Unicode text.') from None
    return value.strip()
def integer(value):
    if type(value) is not int or not 1<=value<=2147483647: raise AgentError('Valid incident ID required.')
    return value
def authorized_row(c,table,key):
    row=mapping(c,select(table).where(table.c.id==record_id(key)))
    if not row: raise LookupError('Record not found.')
    authorize_asset(row['asset_id']); return row

@bp.before_request
def guard():
    local_guard()
    if request.path.endswith('/status'): return
    if not config()['auth_ready']: raise AgentError('Agent authentication is not configured; privileged endpoints are disabled.',503,'AUTH_NOT_CONFIGURED')
    guard_url(agent_engine().url)
    request.max_content_length=32768
    if request.content_length and request.content_length>32768: raise AgentError('Request too large.',413)

@bp.after_request
def headers(response):
    response.headers['Cache-Control']='no-store'; response.headers['X-Content-Type-Options']='nosniff'; return response

@bp.get('/status')
def status():
    try:
        guard_url(agent_engine().url)
        with transaction(agent_engine(),readonly=True) as c: c.execute(select(jobs.c.id).limit(0))
        target=True
    except (RuntimeError,SQLAlchemyError): target=False
    return output(dict(enabled=target,authentication_configured=config()['auth_ready'],automatic_investigation=config()['auto'],
        groq_configured=config()['allow_groq'] and bool(__import__('os').getenv('GROQ_API_KEY')),
        reason=None if target else 'Agent storage, test target, migration, or least-privilege runtime permissions are not ready.'))

@bp.get('/session')
def get_session():
    try: name,user=identity()
    except AgentError: return output(dict(authenticated=False))
    return output(dict(authenticated=True,username=name,roles=user['roles'],assets=[dict(id=k,adapter=config()['assets'][k]['adapter'],event_source=config()['assets'][k]['event_source'],authorized=config()['assets'][k].get('authorized') is True) for k in user['assets']],csrf_token=session['csrf']))

@bp.post('/session')
def sign_in():
    login(agent_engine(),body()); return get_session()

@bp.delete('/session')
@require()
def sign_out(): session.clear(); return output(dict(authenticated=False))

@bp.post('/assets/<asset_id>/evidence')
@require('collector')
def attest(asset_id):
    authorize_asset(asset_id); payload=body({'detection_ids','attest_source_ownership'})
    if payload.get('attest_source_ownership') is not True: raise AgentError('Explicit event-source ownership attestation required.')
    with transaction(agent_engine()) as c: bind(c,asset_id,payload.get('detection_ids'),identity()[0],config())
    return output(dict(asset_id=asset_id,attributed_detection_ids=payload['detection_ids']))

@bp.post('/investigations')
@require('investigator')
def start():
    payload=body({'incident_id','asset_id'}); asset=payload.get('asset_id')
    number=integer(payload.get('incident_id'))
    with transaction(agent_engine()) as c:
        if asset is None:
            incident=get_incident(c,number)
            candidates=c.execute(select(bindings.c.asset_id).where(bindings.c.detection_id.in_(incident.get('detection_ids') or []),
                bindings.c.asset_id.in_(identity()[1]['assets'])).distinct().limit(21)).scalars().all()
            candidates=[key for key in candidates if config()['assets'].get(key,{}).get('authorized') is True]
            if len(candidates)!=1: raise AgentError('Select an explicit asset: incident evidence has no unique authorized asset scope.')
            asset=candidates[0]
        authorize_asset(asset)
        row=enqueue(c,number,asset,identity()[0],config())
    return output(serial(row),202)

@bp.get('/<kind>')
@require()
def listing(kind):
    tables={'investigations':jobs,'approvals':approvals,'executions':executions,'blocks':blocks,'audit':audit}
    table=tables.get(kind)
    if table is None: raise LookupError('Agent endpoint not found.')
    allowed={'page','page_size','asset_id','status','entity_id'}
    if set(request.args)-allowed or any(len(request.args.getlist(k))!=1 for k in request.args): raise AgentError('Unsupported or repeated query parameters.')
    try: page=int(request.args.get('page',1)); size=int(request.args.get('page_size',25))
    except ValueError: raise AgentError('Invalid pagination.')
    if not 1<=page<=10000 or not 1<=size<=100: raise AgentError('Pagination is out of bounds.')
    scopes=identity()[1]['assets']; where=[table.c.asset_id.in_(scopes)]
    asset=request.args.get('asset_id')
    if asset: authorize_asset(asset); where.append(table.c.asset_id==asset)
    if request.args.get('status'):
        if 'status' not in table.c: raise AgentError('Status filter unavailable.')
        if len(request.args['status'])>30: raise AgentError('Invalid status.')
        where.append(table.c.status==request.args['status'])
    if request.args.get('entity_id'):
        if kind!='audit': raise AgentError('Entity filter is available on audit only.')
        where.append(table.c.entity_id==record_id(request.args['entity_id']))
    with transaction(agent_engine(),readonly=True) as c:
        total=c.execute(select(func.count()).select_from(table).where(*where)).scalar_one()
        order=table.c.updated_at if 'updated_at' in table.c else table.c.created_at
        columns=[x for x in table.c if x.name!='state']
        rows=[serial(r) for r in c.execute(select(*columns).where(*where).order_by(order.desc(),table.c.id).offset((page-1)*size).limit(size)).mappings()]
        if kind=='blocks':
            for row in rows: row['effective_active']=row['status']=='ACTIVE' and __import__('datetime').datetime.fromisoformat(row['expires_at'])>stamp()
    return output(dict(items=rows),pagination=dict(page=page,page_size=size,total_items=total,total_pages=(total+size-1)//size))

@bp.get('/investigations/<job_id>')
@require()
def detail(job_id):
    with transaction(agent_engine(),readonly=True) as c:
        row=authorized_row(c,jobs,job_id)
        decision=mapping(c,select(decisions).where(decisions.c.investigation_id==row['id']))
        approval=mapping(c,select(approvals).where(approvals.c.investigation_id==row['id']))
        from backend.agent.response_views import enforcement
        current_enforcement=enforcement(c,row['asset_id'],row['state'].get('incident',{}).get('source_ip'))
        events=[serial(r) for r in c.execute(select(audit).where(audit.c.asset_id==row['asset_id'],audit.c.entity_id.in_([row['id']]+([approval['id']] if approval else []))).order_by(audit.c.created_at,audit.c.id).limit(100)).mappings()]
    return output(dict(investigation=serial(row),decision=serial(decision) if decision else None,approval=serial(approval) if approval else None,audit=events,enforcement=current_enforcement))

@bp.post('/investigations/<job_id>/retry')
@require('investigator')
def retry(job_id):
    body(set())
    with transaction(agent_engine()) as c:
        row=authorized_row(c,jobs,job_id)
        if row['status']!='FAILED' or row['attempts']>=3: raise Conflict('Only failed investigations with retry budget may be retried.')
        if fingerprint(get_incident(c,row['incident_id']))!=row['state']['fingerprint']: raise Conflict('Incident changed; start a new investigation.')
        state={k:row['state'][k] for k in ['investigation_id','incident_id','asset_id','fingerprint']}; state['completed']=[]
        c.execute(update(jobs).where(jobs.c.id==row['id']).values(status='PENDING',state=state,updated_at=stamp()))
        log(c,row['asset_id'],row['id'],identity()[0],'RETRY_REQUESTED')
    return output(dict(id=job_id,status='PENDING'),202)

@bp.post('/approvals/<approval_id>/<action>')
@require('approver')
def approval_action(approval_id,action):
    if action not in {'approve','reject'}: raise LookupError('Action not found.')
    payload=body({'reason'})
    with transaction(agent_engine()) as c:
        authorized_row(c,approvals,approval_id)
        row=decide(c,approval_id,action=='approve',identity()[0],reason(payload.get('reason')),config())
    return output(serial(row))

@bp.post('/approvals/<approval_id>/execute')
@require('enforcer')
def execute_action(approval_id):
    body({'reason'})
    with transaction(agent_engine()) as c:
        authorized_row(c,approvals,approval_id)
        row=execute(c,approval_id,identity()[0],config())
    if row['adapter']=='paynova' and row['status']=='VERIFYING':
        from backend.agent.paynova_recovery import finalize
        row=finalize(agent_engine(),config(),row['id'])
    return output(serial(row),202 if row['status']=='VERIFYING' else 200 if row['status']!='FAILED' else 502)

@bp.post('/blocks/<block_id>/revoke')
@require('enforcer')
def revoke_action(block_id):
    payload=body({'reason','confirmed'})
    if payload.get('confirmed') is not True:raise AgentError('Explicit unblock confirmation is required.')
    with transaction(agent_engine()) as c:
        block=authorized_row(c,blocks,block_id)
        receipt=mapping(c,select(executions).where(executions.c.approval_id==block['approval_id']))
        if not receipt:raise Conflict('Original enforcement receipt is unavailable.')
        from backend.agent.block_lifecycle import unblock
        result,duplicate=unblock(c,receipt['id'],identity()[0],reason(payload.get('reason')))
        row=mapping(c,select(blocks).where(blocks.c.id==block['id']))
    if result['status']=='VERIFYING':
        from backend.agent.paynova_recovery import finalize
        receipt=finalize(agent_engine(),config(),receipt['id'])
        result=receipt['detail'].get('pending_unblock') or receipt['detail'].get('unblock_result') or receipt['detail']['unblock_attempts'][-1]
        with transaction(agent_engine(),readonly=True) as c:row=mapping(c,select(blocks).where(blocks.c.id==block['id']))
    return output(dict(**serial(row),unblock_result=result,duplicate=duplicate),202 if result['status']=='VERIFYING' else 200 if result['success'] else 502)

@bp.errorhandler(LookupError)
def missing(error): return jsonify(error=dict(code='NOT_FOUND',message=str(error))),404

@bp.errorhandler(ValueError)
def invalid(error):
    return jsonify(error=dict(code='CONFLICT' if isinstance(error,Conflict) else 'INVALID_REQUEST',message=str(error))),409 if isinstance(error,Conflict) else 400

@bp.errorhandler(SQLAlchemyError)
@bp.errorhandler(RuntimeError)
def unavailable(error): return jsonify(error=dict(code='AGENT_UNAVAILABLE',message='Agent storage or worker configuration is unavailable.')),503

@bp.errorhandler(HTTPException)
def http_error(error): return jsonify(error=dict(code='HTTP_ERROR',message=error.name)),error.code

def register(app):
    config=app.config.setdefault('AGENT_SETTINGS',load_settings())
    if config['auth_ready']:
        app.secret_key=config['secret']; app.config.update(SESSION_COOKIE_NAME='soc_agent_session',SESSION_COOKIE_HTTPONLY=True,
            SESSION_COOKIE_SAMESITE='Strict',SESSION_COOKIE_SECURE=False,PERMANENT_SESSION_LIFETIME=timedelta(minutes=20),SESSION_REFRESH_EACH_REQUEST=False)
    import os
    from sqlalchemy import create_engine
    url=os.getenv('SOC_AGENT_DATABASE_URL')
    if url and 'agent_engine' not in app.extensions:
        engine=create_engine(url,connect_args={'connect_timeout':3},pool_size=2,max_overflow=0)
        guard_url(engine.url)
        from sqlalchemy.engine import make_url
        primary=make_url(app.config['SQLALCHEMY_DATABASE_URI'])
        if engine.url.database!=primary.database or engine.url.host!=primary.host or engine.url.port!=primary.port:
            raise RuntimeError('Agent and central SOC must use the same authorized test database.')
        app.extensions['agent_engine']=engine
    app.register_blueprint(bp)
    @app.errorhandler(AgentError)
    def failure(error): return jsonify(error=dict(code=error.code,message=error.message)),error.status
    @app.errorhandler(Conflict)
    def conflict(error): return jsonify(error=dict(code='CONFLICT',message=str(error))),409
    @app.after_request
    def secure_agent_error(response):
        if request.path.startswith('/api/agent/'): response.headers['Cache-Control']='no-store'
        return response
    from backend.agent.events import install
    install()

# Register narrowly scoped lifecycle routes on the same authenticated blueprint.
from backend.agent import block_routes
from backend.agent.paynova import register_routes as register_paynova_routes
register_paynova_routes(bp)

from backend.agent.response_views import register as register_response_views
register_response_views(bp)
