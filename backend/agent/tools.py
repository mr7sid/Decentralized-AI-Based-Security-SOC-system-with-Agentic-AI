"""Bounded evidence reads. IP history never creates asset attribution."""
from datetime import datetime,timedelta,timezone
from sqlalchemy import select, and_, or_, func
from database.models import Detection, Incident
from backend.agent.storage import bindings, jobs, approvals, blocks, mapping, stamp
from backend.agent.config import digest

D,I=Detection.__table__,Incident.__table__
APPROVAL_FINGERPRINT_VERSION='security-approval-v2'
def serial(row):
    def value(item):
        if isinstance(item,datetime):
            return (item.replace(tzinfo=timezone.utc) if item.tzinfo is None else item.astimezone(timezone.utc)).isoformat()
        return item
    return {key:value(item) for key,item in dict(row).items()}
def fingerprint(incident):
    fields=['id','source_ip','severity','correlation_risk_score','status','verdict','detection_ids','nodes_involved','triggered_rules','multi_stage_attack','attack_types','description','alert_name','event_time','alert_time']
    values={key:incident.get(key) for key in fields}
    for key in ('event_time','alert_time'):
        value=values[key]
        if isinstance(value,str):value=datetime.fromisoformat(value.replace('Z','+00:00'))
        if isinstance(value,datetime):
            values[key]=(value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)).isoformat()
    for key in ['detection_ids','nodes_involved','triggered_rules','attack_types']:
        if isinstance(values[key],list): values[key]=sorted(values[key],key=str)
    return digest(values)
def approval_fingerprint(c,incident,asset_id,rows=None):
    """Versioned authorization evidence, separate from mutable workflow snapshots.

    Use the existing policy's meaningful-evidence predicate. Harmless linked
    observations and display/processing timestamps are not block authorization.
    Detection contents, IDs, event timestamps and asset bindings ARE covered.
    """
    ids=incident.get('detection_ids') or []
    if not isinstance(ids,list) or len(ids)>10000 or any(type(x) is not int or x<=0 for x in ids):
        raise ValueError('Invalid or oversized incident evidence references.')
    if rows is None:
        rows=c.execute(select(*[col for col in D.c if col.name not in {'canonical_payload','ingestion_result'}])
            .where(D.c.id.in_(ids)).order_by(D.c.id)).mappings().all()
    scoped=set(c.execute(select(bindings.c.detection_id).where(bindings.c.asset_id==asset_id,bindings.c.detection_id.in_(ids))).scalars())
    security=[]
    for row in rows:
        if not (row['prediction']==1 or row['risk_score']>=10 or row['triggered_rules']):
            continue
        value=serial(row)
        value.pop('canonical_payload',None);value.pop('ingestion_result',None)
        when=datetime.fromisoformat(value['timestamp'].replace('Z','+00:00'))
        value['timestamp']=(when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when.astimezone(timezone.utc)).isoformat()
        value['triggered_rules']=sorted(set(value['triggered_rules']))
        value['asset_bound']=value['id'] in scoped
        security.append(value)
    assessment={k:incident.get(k) for k in ('id','source_ip','severity','correlation_risk_score','status','verdict',
        'nodes_involved','triggered_rules','multi_stage_attack','attack_types')}
    for key in ('nodes_involved','triggered_rules','attack_types'):
        assessment[key]=sorted(set(assessment[key] or []))
    return digest(dict(version=APPROVAL_FINGERPRINT_VERSION,asset_id=asset_id,incident=assessment,
        evidence=sorted(security,key=lambda r:r['id']),missing_ids=sorted(set(ids)-{r['id'] for r in rows})))

def get_incident(c,incident_id):
    row=mapping(c,select(I).where(I.c.id==incident_id))
    if not row: raise LookupError('Incident not found.')
    return serial(row)
def evidence(c,state):
    incident=get_incident(c,state['incident_id']); ids=incident.get('detection_ids') or []
    if not isinstance(ids,list) or any(type(x) is not int or x<=0 for x in ids): raise ValueError('Invalid stored incident evidence IDs.')
    limitations=[]
    if len(ids)>100: limitations.append('Linked evidence truncated to 100 records.')
    rows=c.execute(select(*[col for col in D.c if col.name not in {'canonical_payload','ingestion_result'}])
        .join(bindings,and_(bindings.c.detection_id==D.c.id,bindings.c.asset_id==state['asset_id']))
        .where(D.c.id.in_(ids[:100]),D.c.source_ip==incident['source_ip']).order_by(D.c.id).limit(100)).mappings().all()
    if len(rows)!=len(set(ids)): limitations.append('Some linked detections are missing, inconsistent, or not explicitly attributed to this asset.')
    if not ids: limitations.append('Incident has no stored detection references.')
    if fingerprint(incident)!=state['fingerprint']: limitations.append('Incident changed since investigation was queued.')
    # Descriptions and rule labels are untrusted; cap every text value sent to LLM.
    incident['description']=str(incident.get('description') or '')[:2000]
    return {'incident':incident,'evidence':[serial(r) for r in rows],'limitations':limitations}
def history(c,state,config):
    rows=c.execute(select(D.c.id,D.c.node,D.c.risk_score,D.c.prediction,D.c.timestamp)
        .join(bindings,and_(bindings.c.detection_id==D.c.id,bindings.c.asset_id==state['asset_id']))
        .where(D.c.source_ip==state['incident']['source_ip'],D.c.timestamp>=stamp()-timedelta(hours=config['history_hours']),
               D.c.timestamp<=stamp(),or_(D.c.prediction==1,D.c.risk_score>=10))
        .order_by(D.c.timestamp.desc(),D.c.id.desc()).limit(101)).mappings().all()
    result={'history':[serial(r) for r in rows[:100]]}
    if len(rows)>100: result['limitations']=state.get('limitations',[])+['IP history truncated to 100 records.']
    return result
def prior(c,state):
    asset,ip=state['asset_id'],state['incident']['source_ip']
    return {'prior':{
        'active_blocks':[serial(r) for r in c.execute(select(blocks).where(blocks.c.asset_id==asset,blocks.c.target_ip==ip,blocks.c.status.in_(['ACTIVE','BLOCK_SIMULATED']),blocks.c.expires_at>stamp()).limit(10)).mappings()],
        'investigations':[serial(r) for r in c.execute(select(jobs.c.id,jobs.c.status,jobs.c.incident_id,jobs.c.updated_at).join(I,I.c.id==jobs.c.incident_id).where(jobs.c.asset_id==asset,I.c.source_ip==ip).order_by(jobs.c.created_at.desc()).limit(20)).mappings()],
        'approvals':[serial(r) for r in c.execute(select(approvals.c.id,approvals.c.status,approvals.c.target_ip,approvals.c.created_at).where(approvals.c.asset_id==asset,approvals.c.target_ip==ip).order_by(approvals.c.created_at.desc()).limit(20)).mappings()]}}
