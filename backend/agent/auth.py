import hashlib
import secrets
from datetime import timedelta
from functools import wraps
from ipaddress import ip_address
from urllib.parse import urlsplit
from flask import request, session, current_app
from werkzeug.security import check_password_hash
from sqlalchemy import select, insert, update
from backend.agent.config import digest
from backend.agent.storage import attempts, transaction, mapping, stamp

class AgentError(Exception):
    def __init__(self,message,status=400,code='INVALID_REQUEST'): self.message,self.status,self.code=message,status,code

def local_guard():
    try: local=ip_address(request.remote_addr or '').is_loopback
    except ValueError: local=False
    if not local or urlsplit(request.host_url).hostname not in {'127.0.0.1','localhost','::1'}:
        raise AgentError('Agent access is restricted to this machine.',403,'LOCAL_ONLY')
    origin=request.headers.get('Origin')
    allowed=current_app.config.get('DASHBOARD_FRONTEND_ORIGINS',())
    from backend.dashboard import local_origin
    if origin and (origin not in allowed or not local_origin(origin)): raise AgentError('Origin is not authorized.',403,'ORIGIN_DENIED')

def identity():
    config=current_app.config['AGENT_SETTINGS']; name=session.get('analyst'); user=config['users'].get(name)
    if not user or not secrets.compare_digest(session.get('version',''),digest(user)):
        raise AgentError('Analyst authentication required.',401,'AUTH_REQUIRED')
    return name,user

def require(role=None):
    def decorator(fn):
        @wraps(fn)
        def guarded(*args,**kwargs):
            name,user=identity()
            if role and role not in user['roles'] and 'admin' not in user['roles']:
                raise AgentError('Analyst role is not authorized.',403,'ROLE_DENIED')
            if request.method!='GET' and not secrets.compare_digest(request.headers.get('X-CSRF-Token',''),session.get('csrf','!')):
                raise AgentError('Valid CSRF token required.',403,'CSRF_DENIED')
            return fn(*args,**kwargs)
        return guarded
    return decorator

def authorize_asset(asset_id):
    if not isinstance(asset_id,str) or not 1<=len(asset_id)<=64: raise AgentError('A valid asset identifier is required.')
    _,user=identity()
    if asset_id not in user['assets']: raise AgentError('Asset scope is not authorized.',403,'ASSET_DENIED')

def login(engine,payload):
    if not isinstance(payload,dict) or set(payload)!={'username','password'}: raise AgentError('Username and password required.')
    name,password=payload['username'],payload['password']
    if not isinstance(name,str) or not isinstance(password,str) or len(name)>100 or not 1<=len(password)<=512: raise AgentError('Invalid credentials.',401)
    # This custom header forces browser preflight; foreign origins are denied.
    if request.headers.get('X-Agent-Client')!='dashboard': raise AgentError('Agent client header required.',403)
    config=current_app.config['AGENT_SETTINGS']; user=config['users'].get(name)
    key=hashlib.sha256((request.remote_addr+'|'+name).encode()).hexdigest()[:36]
    with transaction(engine) as c:
        c.execute(__import__('sqlalchemy').text('SELECT pg_advisory_xact_lock(:k)'),{'k':int.from_bytes(hashlib.sha256(key.encode()).digest()[:8],'big',signed=True)})
        row=mapping(c,select(attempts).where(attempts.c.id==key).with_for_update()); now=stamp()
        if row and row['window_start']+timedelta(minutes=1)>now and row['failures']>=5: raise AgentError('Too many login attempts.',429,'RATE_LIMITED')
        failures=(row['failures'] if row and row['window_start']+timedelta(minutes=1)>now else 0)
        valid=bool(user and check_password_hash(user['password_hash'],password))
        values=dict(failures=0 if valid else failures+1,window_start=row['window_start'] if failures else now)
        c.execute(update(attempts).where(attempts.c.id==key).values(**values) if row else insert(attempts).values(id=key,**values))
    if not valid: raise AgentError('Invalid credentials.',401,'INVALID_CREDENTIALS')
    session.clear(); session.permanent=True
    session.update(analyst=name,version=digest(user),csrf=secrets.token_urlsafe(32))
    return name
