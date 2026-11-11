"""Opt-in transactional outbox: enqueue only, never call Groq in ingestion."""
from flask import current_app,has_app_context
from sqlalchemy import event
from sqlalchemy import text
from sqlalchemy.orm import Session
from database.models import Incident
from backend.agent.storage import guard_url
from backend.agent.service import enqueue,scoped_ids

_installed=False
def active():
    if not has_app_context(): return None
    config=current_app.config.get('AGENT_SETTINGS')
    return config if config and config['auto'] and config['auth_ready'] else None
def before_flush(session,*_):
    config=active()
    if not config: return
    candidates=[]
    for row in list(session.new)+list(session.dirty):
        if isinstance(row,Incident) and (row in session.new or session.is_modified(row,include_collections=True)):
            candidates.append(row)
    session.info['agent_incidents']=candidates
def after_flush(session,*_):
    config=active(); candidates=session.info.pop('agent_incidents',[])
    if not config or not candidates: return
    connection=session.connection(); guard_url(connection.engine.url)
    connection.execute(text('SET LOCAL statement_timeout = 3000'))
    connection.execute(text('SET LOCAL lock_timeout = 2000'))
    for row in candidates:
        if row.severity not in config.get('auto_severities',{'HIGH','CRITICAL'}) or row.status == 'RESOLVED':
            continue
        for asset,definition in config['assets'].items():
            # Unknown provenance is never assigned from IP similarity.
            if definition.get('authorized') is True and set(scoped_ids(connection,asset)) & set(row.detection_ids or []):
                enqueue(connection,row.id,asset,'automatic-outbox',config,automatic=True)
def install():
    global _installed
    if _installed: return
    event.listen(Session,'before_flush',before_flush)
    event.listen(Session,'after_flush_postexec',after_flush)
    _installed=True
