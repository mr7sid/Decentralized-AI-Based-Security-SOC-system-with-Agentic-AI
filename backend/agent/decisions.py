"""Strict external-output validation and deterministic, independent policy."""
import ipaddress
import json
import math
import os
from datetime import datetime, timezone
from backend.agent.config import digest, asset_for
from backend.agent.prompts import SYSTEM
from backend.agent.errors import InvestigationFailure

SCHEMA={'type':'object','additionalProperties':False,'properties':{
    'recommended_action':{'type':'string','enum':['MONITOR','ALERT','REQUEST_BLOCK']},
    'reasoning':{'type':'string'}, 'supporting_detection_ids':{'type':'array','items':{'type':'integer'}},
    'confidence':{'type':'number'},'uncertainty':{'type':'string'}},
    'required':['recommended_action','reasoning','supporting_detection_ids','confidence','uncertainty']}

def validate_output(value,allowed_ids):
    if isinstance(value,str):
        if len(value)>16000: raise ValueError('Oversized LLM output.')
        def pairs(items):
            result={}
            for k,v in items:
                if k in result: raise ValueError('Duplicate JSON keys.')
                result[k]=v
            return result
        value=json.loads(value,object_pairs_hook=pairs)
    if not isinstance(value,dict) or set(value)!=set(SCHEMA['required']): raise ValueError('Unexpected LLM fields.')
    if value['recommended_action'] not in SCHEMA['properties']['recommended_action']['enum']: raise ValueError('Unknown action.')
    for key in ['reasoning','uncertainty']:
        if not isinstance(value[key],str) or not 1<=len(value[key])<=4000 or '\x00' in value[key]: raise ValueError('Invalid assessment text.')
    ids=value['supporting_detection_ids']
    if not isinstance(ids,list) or len(ids)>100 or any(type(x) is not int for x in ids) or len(set(ids))!=len(ids) or not set(ids)<=set(allowed_ids): raise ValueError('Unsupported evidence citation.')
    confidence=value['confidence']
    if type(confidence) not in (float,int) or not math.isfinite(confidence) or not 0<=confidence<=1: raise ValueError('Invalid confidence.')
    return value

def analyze(state,config):
    if not config['allow_groq'] or not os.getenv('GROQ_API_KEY'):
        raise InvestigationFailure('GROQ_NOT_CONFIGURED','Groq evidence transfer is disabled or credentials unavailable.')
    from groq import Groq
    # Fixed service endpoint; no output-controlled URLs/tools. SDK retries are
    # disabled so a worker lease has a strict network-time upper bound.
    import httpx
    with Groq(api_key=os.environ['GROQ_API_KEY'],base_url='https://api.groq.com',timeout=15,max_retries=0,
              http_client=httpx.Client(timeout=15,trust_env=False,follow_redirects=False)) as client:
        # Keep full evidence in the persisted checkpoint. Send a minimal factual
        # projection, not repeated UUIDs/IPs and the same events again as history.
        fields=('id','node','prediction','risk_score','ml_confidence','attack_type','triggered_rules','timestamp','origin')
        rows=[{k:r[k] for k in fields if k in r} for r in state.get('evidence',[])]
        ids={r['id'] for r in rows}
        evidence={'incident':state.get('incident'),'evidence':rows,
            'history':[r for r in state.get('history',[]) if r['id'] not in ids],
            'prior':{k:v[:5] for k,v in state.get('prior',{}).items()},'limitations':state.get('limitations',[])}
        paynova_context = None
        asset = config.get('assets', {}).get(state.get('asset_id'), {})
        if asset.get('adapter') == 'paynova':
            from backend.agent.paynova import validate_asset, CLIENT
            validate_asset(asset)
            paynova_context = dict(asset_id=state['asset_id'], application='PayNova',
                mode='authorized_local_application_demo', dedicated_test_client=CLIENT,
                observed_source_is_dedicated_test_client=state.get('incident', {}).get('source_ip') == CLIENT,
                developer_access_address='127.0.0.1', maximum_block_seconds=config['block_seconds'],
                requires_separate_analyst_approval=True, external_ip_enforcement_allowed=False)
            evidence['verified_response_scope'] = paynova_context
        encoded=json.dumps(evidence,default=str)
        if len(encoded.encode('utf-8'))>48000: raise InvestigationFailure('EVIDENCE_INPUT_TOO_LARGE','Evidence exceeds the bounded LLM input budget.')
        budget = int(os.getenv('GROQ_MAX_COMPLETION_TOKENS','1536'))
        if not 1024 <= budget <= 8192: raise ValueError('Completion budget must be 1024..8192.')
        options = {'reasoning_effort':'low'} if config['model'] in {'openai/gpt-oss-20b','openai/gpt-oss-120b'} else {}
        messages=[{'role':'system','content':SYSTEM}]
        if paynova_context:
            messages.append({'role':'system','content':
                'This asset has a verified, explicitly authorized local application response scope provided in verified_response_scope. '
                'REQUEST_BLOCK is a proposal for a temporary PayNova-only restriction of the dedicated test client, requiring separate human approval; '
                'it does not authorize you to execute anything. REQUEST_BLOCK creates the pending analyst approval request; '
                'prior analyst approval is NOT required to recommend REQUEST_BLOCK. ALERT creates an alert only and does NOT request block approval. '
                'Do not choose ALERT merely because analyst approval is required: REQUEST_BLOCK is how that approval is requested. '
                'When repeated corroborated malicious activity from that dedicated client warrants '
                'temporary containment, consider REQUEST_BLOCK. Use ALERT or MONITOR when warranted by uncertainty or benign evidence. '
                'Do not assume any other address is eligible; deterministic policy remains independent.'})
        messages.append({'role':'user','content':encoded})
        response=client.chat.completions.create(model=config['model'],temperature=0,max_completion_tokens=budget,**options,
            response_format={'type':'json_schema','json_schema':{'name':'soc_assessment','strict':True,'schema':SCHEMA}},
            messages=messages)
        if not response.choices or response.choices[0].finish_reason!='stop': raise InvestigationFailure('MODEL_OUTPUT_INCOMPLETE','Incomplete Groq response.')
        return validate_output(response.choices[0].message.content,[r['id'] for r in state.get('evidence',[])])

def policy(state,config):
    asset=asset_for(config,state['asset_id']); incident=state['incident']; ip=ipaddress.ip_address(incident['source_ip'])
    reasons=list(state.get('limitations',[])); evidence=state.get('evidence',[])
    addresses=[ip]+([ip.ipv4_mapped] if getattr(ip,'ipv4_mapped',None) else [])
    def in_ranges(key): return any(address in ipaddress.ip_network(x,strict=False) for address in addresses for x in asset.get(key,[]))
    # A single socket-bound, explicitly authorized PayNova demo identity is the
    # only non-global exception. Other assets and all other loopback stay protected.
    local_demo = False
    if asset.get('adapter') == 'paynova':
        from backend.agent.paynova import validate_asset, CLIENT
        validate_asset(asset)
        local_demo = str(ip) == CLIENT
        if not local_demo: reasons.append('Address is outside the single authorized PayNova demo client.')
    if not local_demo and any(not address.is_global or address.is_multicast or address.is_reserved or address.is_unspecified for address in addresses):
        reasons.append('Internal, reserved, multicast or non-global address is protected.')
    if in_ranges('allowlist'): reasons.append('Address is allowlisted.')
    if in_ranges('shared_ips') or not in_ranges('dedicated_ips'): reasons.append('Shared/NAT attribution is unresolved; a dedicated address is not attested.')
    if incident['status']=='RESOLVED': reasons.append('Incident is resolved.')
    if incident.get('verdict','UNDETERMINED').upper() not in {'UNDETERMINED','MALICIOUS','TRUE_POSITIVE'}:
        reasons.append('Incident verdict indicates a false positive, benign activity, or an unknown classification.')
    now=datetime.now(timezone.utc)
    if not evidence: reasons.append('No authorized linked evidence.')
    for row in evidence:
        when=datetime.fromisoformat(row['timestamp'].replace('Z','+00:00'))
        if when>now or (now-when).total_seconds()>config['max_evidence_age']: reasons.append('Evidence is future-dated or stale.'); break
    if not state.get('analysis',{}).get('supporting_detection_ids'): reasons.append('No validated supporting citations.')
    meaningful=[r for r in evidence if r['prediction']==1 or r['risk_score']>=10 or r['triggered_rules']]
    if len(meaningful)<2 or len({r['node'] for r in meaningful})<2: reasons.append('Insufficient independently scoped cross-node evidence.')
    if state.get('prior',{}).get('active_blocks'): reasons.append('An active block already exists for this asset/address.')
    return {'block_allowed':not reasons,'reasons':sorted(set(reasons)),'asset_digest':digest(asset)}

def choose(state):
    proposed=state['analysis']['recommended_action']
    return 'ALERT' if proposed=='REQUEST_BLOCK' and not state['policy']['block_allowed'] else proposed
