"""Authorized local Flask demo; uses the same effective blocklist predicate.

No X-Forwarded-For trust, client-supplied IP override or remote asset access.
"""
import os
from flask import Flask,request,jsonify
from sqlalchemy import create_engine
from backend.agent.config import load_settings,asset_for
from backend.agent.storage import transaction,guard_url
from backend.agent.adapters import is_blocked

def create_site(engine,config,asset_id):
    asset=asset_for(config,asset_id)
    if asset['adapter']!='application_blocklist' or asset.get('local_demo') is not True:
        raise RuntimeError('Explicit application-level local demo authorization required.')
    guard_url(engine.url)
    app=Flask('authorized_agent_demo')
    @app.before_request
    def enforce():
        try:
            with transaction(engine,readonly=True) as c: denied=is_blocked(c,asset_id,request.remote_addr)
        except Exception:
            return jsonify(error='Blocklist verification unavailable.'),503
        if denied: return jsonify(error='Access denied by authorized asset blocklist.',asset_id=asset_id),403
    @app.get('/')
    def home(): return jsonify(service='authorized_local_demo',asset_id=asset_id,status='accessible')
    return app

def main():
    url=os.environ.get('SOC_AGENT_DATABASE_URL'); asset=os.environ.get('AGENT_DEMO_ASSET')
    if not url or not asset: raise SystemExit('Explicit test database and AGENT_DEMO_ASSET required.')
    engine=create_engine(url,connect_args={'connect_timeout':3})
    app=create_site(engine,load_settings(),asset)
    app.run(host='127.0.0.1',port=5090,debug=False,use_reloader=False)
if __name__=='__main__': main()
