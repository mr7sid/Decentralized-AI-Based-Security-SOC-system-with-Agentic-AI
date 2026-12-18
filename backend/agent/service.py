"""Transactional job, evidence-binding and audit operations."""
from datetime import timedelta
from uuid import uuid4
from sqlalchemy import select, insert, update, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from backend.agent.storage import jobs,decisions,approvals,bindings,audit,mapping,stamp
from backend.agent.config import digest,asset_for
from backend.agent.tools import get_incident,fingerprint,approval_fingerprint,APPROVAL_FINGERPRINT_VERSION

def uid(): return str(uuid4())
def log(c,asset,entity,actor,event,detail=None):
    c.execute(insert(audit).values(id=uid(),asset_id=asset,entity_id=entity,actor=actor,event=event,detail=detail or {},created_at=stamp()))
def scoped_ids(c,asset):
    return c.execute(select(bindings.c.detection_id).where(bindings.c.asset_id==asset).order_by(bindings.c.detection_id).limit(10001)).scalars().all()
def enqueue(c,incident_id,asset_id,actor,config,automatic=False):
    asset=asset_for(config,asset_id); incident=get_incident(c,incident_id)
    ids=scoped_ids(c,asset_id)
    if len(ids)>10000: raise ValueError('Asset evidence limit reached; narrow the authorized asset source.')
    current=fingerprint(incident)
    bound = sorted(set(ids)&set(incident.get('detection_ids') or []))
    material = [incident.get('severity'),int(incident['correlation_risk_score'])//10,
                sorted(incident.get('nodes_involved') or []),sorted(incident.get('triggered_rules') or []),
                len(bound)//config.get('auto_batch',5),incident.get('verdict'),incident.get('status')]
    version=digest([APPROVAL_FINGERPRINT_VERSION,['automatic',material] if automatic else current,digest(asset),None if automatic else bound])
    job_id=uid(); now=stamp()
    state=dict(investigation_id=job_id,incident_id=incident_id,asset_id=asset_id,fingerprint=current,completed=[],automatic=automatic)
    if automatic:
        existing=mapping(c,select(jobs).where(jobs.c.incident_id==incident_id,jobs.c.asset_id==asset_id,jobs.c.fingerprint==version))
        if existing:
            # A bucket suppresses NEW jobs, not updates to a never-started
            # snapshot. Otherwise the final event inside a bucket makes every
            # queued approval stale before the worker can even claim it.
            if existing['status']=='PENDING' and existing['attempts']==0 and existing['state']['fingerprint']!=current:
                state['investigation_id']=existing['id']
                c.execute(update(jobs).where(jobs.c.id==existing['id']).values(state=state,updated_at=now))
                log(c,asset_id,existing['id'],actor,'PENDING_SNAPSHOT_REFRESHED',{'incident_id':incident_id,'bound_evidence_count':len(bound)})
                return mapping(c,select(jobs).where(jobs.c.id==existing['id']))
            return existing
        pending=mapping(c,select(jobs).where(jobs.c.incident_id==incident_id,jobs.c.asset_id==asset_id,
            jobs.c.status=='PENDING',jobs.c.attempts==0,jobs.c.state['automatic'].as_boolean()==True)
            .order_by(jobs.c.created_at.desc()).limit(1).with_for_update())
        if pending:
            state['investigation_id']=pending['id']
            c.execute(update(jobs).where(jobs.c.id==pending['id']).values(fingerprint=version,state=state,updated_at=now))
            log(c,asset_id,pending['id'],actor,'PENDING_INVESTIGATION_COALESCED',{'incident_id':incident_id,'bound_evidence_count':len(bound)})
            return mapping(c,select(jobs).where(jobs.c.id==pending['id']))
    result=c.execute(pg_insert(jobs).values(id=job_id,incident_id=incident_id,asset_id=asset_id,fingerprint=version,
        status='PENDING',state=state,created_at=now,updated_at=now,attempts=0)
        .on_conflict_do_nothing(index_elements=['incident_id','asset_id','fingerprint']).returning(jobs.c.id)).scalar()
    if result:
        log(c,asset_id,job_id,actor,'INVESTIGATION_QUEUED',{'incident_id':incident_id})
        return mapping(c,select(jobs).where(jobs.c.id==job_id))
    return mapping(c,select(jobs).where(jobs.c.incident_id==incident_id,jobs.c.asset_id==asset_id,jobs.c.fingerprint==version))

def bind(c,asset_id,ids,actor,config):
    asset_for(config,asset_id)
    if not isinstance(ids,list) or not 1<=len(ids)<=100 or any(type(x) is not int or x<=0 for x in ids): raise ValueError('Supply 1–100 detection IDs.')
    from database.models import Detection
    found=set(c.execute(select(Detection.id).where(Detection.id.in_(ids))).scalars())
    if found!=set(ids): raise LookupError('Some detection records do not exist.')
    for number in sorted(found):
        c.execute(pg_insert(bindings).values(id=uid(),asset_id=asset_id,detection_id=number,actor=actor,created_at=stamp())
            .on_conflict_do_nothing(index_elements=['asset_id','detection_id']))
    log(c,asset_id,uid(),actor,'EVIDENCE_SCOPE_ATTESTED',{'detection_ids':sorted(found),'event_source':config['assets'][asset_id]['event_source']})

def save_decision(c,state,config):
    existing=mapping(c,select(decisions).where(decisions.c.investigation_id==state['investigation_id']))
    if existing: return
    result={'analysis':state['analysis'],'policy':state['policy'],'evidence_ids':[r['id'] for r in state.get('evidence',[])], 'limitations':state.get('limitations',[]),'reasoning_provider':state.get('reasoning_provider')}
    c.execute(insert(decisions).values(id=uid(),investigation_id=state['investigation_id'],action=state['action'],result=result,created_at=stamp()))
    log(c,state['asset_id'],state['investigation_id'],'worker','DECISION_PERSISTED',{'action':state['action']})
    if state['action']=='REQUEST_BLOCK':
        if fingerprint(get_incident(c,state['incident_id']))!=state['fingerprint']: raise ValueError('Incident changed before decision persistence.')
        current=get_incident(c,state['incident_id'])
        security_fingerprint=approval_fingerprint(c,current,state['asset_id'])
        if security_fingerprint!=approval_fingerprint(c,state['incident'],state['asset_id'],state['evidence']):
            raise ValueError('Security evidence changed before decision persistence.')
        approval_id=uid()
        c.execute(insert(approvals).values(id=approval_id,investigation_id=state['investigation_id'],incident_id=state['incident_id'],
            asset_id=state['asset_id'],target_ip=state['incident']['source_ip'],fingerprint=security_fingerprint,status='PENDING',
            reason=state['analysis']['reasoning'],created_at=stamp(),expires_at=stamp()+timedelta(seconds=config['approval_seconds']),
            block_seconds=config['block_seconds'],asset_digest=state['policy']['asset_digest']))
        log(c,state['asset_id'],approval_id,'worker','APPROVAL_REQUESTED',{'incident_id':state['incident_id']})
