"""Deny-by-default operator configuration. No secrets are returned to clients."""
import hashlib
import ipaddress
import json
import os
import re

def digest(value): return hashlib.sha256(json.dumps(value,sort_keys=True,default=str,separators=(',',':')).encode()).hexdigest()
def settings(app):
    return app.config['AGENT_SETTINGS']
def load_settings():
    assets=json.loads(os.getenv('AGENT_ASSETS_JSON','{}'))
    users=json.loads(os.getenv('AGENT_USERS_JSON','{}'))
    if not isinstance(assets,dict) or not isinstance(users,dict) or len(assets)>20 or len(users)>50:
        raise ValueError('Invalid bounded agent configuration.')
    for key, asset in assets.items():
        if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}',key) or not isinstance(asset,dict): raise ValueError('Invalid asset identity.')
        if asset.get('adapter') not in {'simulation','application_blocklist','paynova'}: raise ValueError('Unknown enforcement adapter.')
        if asset.get('adapter') == 'paynova':
            from backend.agent.paynova import validate_asset
            validate_asset(asset)
        if not isinstance(asset.get('event_source'),str) or not 1<=len(asset['event_source'])<=100: raise ValueError('Asset event_source required.')
        for field in ['allowlist','shared_ips','dedicated_ips']:
            values=asset.get(field,[])
            if not isinstance(values,list) or len(values)>100: raise ValueError('Invalid IP configuration.')
            for value in values: ipaddress.ip_network(value,strict=False)
            if field=='dedicated_ips' and any(ipaddress.ip_network(value,strict=False).prefixlen != ipaddress.ip_network(value,strict=False).max_prefixlen for value in values):
                raise ValueError('Dedicated attribution requires individual host IPs, not broad networks.')
        if asset.get('adapter')=='application_blocklist' and asset.get('authorized') is True and asset.get('local_demo') is not True:
            raise ValueError('Application adapter is restricted to the explicitly authorized local demo.')
    for name,user in users.items():
        if not re.fullmatch(r'[a-zA-Z0-9_.-]{1,100}',name) or not isinstance(user,dict): raise ValueError('Invalid analyst configuration.')
        if not str(user.get('password_hash','')).startswith(('scrypt:','pbkdf2:sha256:')): raise ValueError('Analysts require password hashes.')
        if not set(user.get('roles',[])) <= {'collector','investigator','approver','enforcer','admin'}: raise ValueError('Unknown analyst role.')
        if not user.get('assets') or not set(user['assets']) <= set(assets): raise ValueError('Explicit analyst asset scopes required.')
    secret=os.getenv('AGENT_SESSION_SECRET','')
    severities = set(os.getenv('AGENT_AUTO_SEVERITIES','HIGH,CRITICAL').split(','))
    batch = int(os.getenv('AGENT_AUTO_EVIDENCE_BATCH','5'))
    if not severities or not severities <= {'LOW','MEDIUM','HIGH','CRITICAL'} or not 1 <= batch <= 100:
        raise ValueError('Invalid automatic investigation eligibility settings.')
    return dict(assets=assets,users=users,secret=secret,auth_ready=len(secret)>=48 and bool(users),
        auto=os.getenv('AGENT_AUTO_INVESTIGATE','0')=='1', auto_severities=severities, auto_batch=batch,
        model=os.getenv('GROQ_MODEL','openai/gpt-oss-20b'),
        allow_groq=os.getenv('AGENT_ALLOW_GROQ_EVIDENCE','0')=='1',
        approval_seconds=900,block_seconds=300,max_evidence_age=3600,history_hours=24)

def asset_for(config,asset_id):
    asset=config['assets'].get(asset_id)
    if not asset or asset.get('authorized') is not True: raise ValueError('Asset is not explicitly authorized.')
    return asset
