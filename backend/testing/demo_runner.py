"""Controlled labeled events through actual node HTTP APIs. Never inserts SQL."""
import argparse
from datetime import datetime,timezone
import getpass
import ipaddress
import json
import os
from pathlib import Path
import sys
import time
from uuid import uuid4
import requests

ROOT=Path(__file__).resolve().parents[2]
SCENARIOS=['normal','auth','web','network','cross','agent','approval']


def event(node,source,index,run_id,normal=False):
    common={'source_ip':source,'timestamp':datetime.now(timezone.utc).isoformat(),'event_id':str(uuid4())}
    if node=='auth':
        return dict(common,username=f'synthetic-{run_id[:8]}-user-{index%3}',login_successful=normal,user_agent='SOC Synthetic Demo / Desktop')
    if node=='web':
        return dict(common,method='GET',path='/health/status' if normal else '/../../etc/passwd?q=union%20select%20password%20from%20users',status_code=200 if normal else 403,bytes=1200 if normal else 100)
    return dict(common,destination_ip='198.51.100.80',source_port=45000,destination_port=443,protocol=6,
                packet_count=6 if normal else 1000,bytes_transferred=1200 if normal else 250000,
                connection_duration=1000000,syn_flag_count=1 if normal else 500,rst_flag_count=0 if normal else 500,ack_flag_count=5 if normal else 0)


class Demo:
    def __init__(self,profile,asset_id,timeout=90,username=None,password=None):
        import re
        if not re.fullmatch(r'[a-zA-Z0-9_-]{1,48}',profile):raise ValueError('Invalid managed profile.')
        from dotenv import dotenv_values
        from backend.agent.ingestion_identity import definition
        self.values={**{k:v for k,v in dotenv_values(ROOT/'.env').items() if v is not None},**os.environ}
        manifest=ROOT/'logs'/'managed-soc'/profile/'processes.json'
        self.state=json.loads(manifest.read_text())
        from backend.agent.storage import CLONE
        if self.state.get('database')!=CLONE or not self.state.get('ready'):raise RuntimeError('Start a verified managed SOC profile against the approved clone first.')
        if (set(self.state.get('ports',{}))!={'central','auth','web','network','frontend'}
                or any(type(p) is not int or not 1024<=p<=65535 or p==5432 for p in self.state['ports'].values())):
            raise ValueError('Invalid local service ports in the managed manifest.')
        self.asset_id=asset_id;self.assets=json.loads(self.values.get('AGENT_ASSETS_JSON','{}'))
        asset=self.assets.get(asset_id,{})
        self.run_id=str(uuid4());self.context={'asset_id':asset_id,'event_source':asset.get('event_source'),'synthetic':True,'run_id':self.run_id}
        self.asset,self.key=definition(self.context,self.assets)
        self.session=requests.Session();self.session.trust_env=False
        self.timeout=timeout;self.username=username;self.password=password;self.csrf=None
    def url(self,name,path):return 'http://127.0.0.1:'+str(self.state['ports'][name])+path
    def request(self,method,name,path,body=None,token=False):
        headers={}
        if name=='central' and method!='GET':
            headers['X-Agent-Client']='dashboard'
            if self.csrf:headers['X-CSRF-Token']=self.csrf
        if token:headers['Authorization']='Bearer '+self.key
        r=self.session.request(method,self.url(name,path),json=body,headers=headers,timeout=15,allow_redirects=False)
        try:data=r.json()
        except ValueError:raise RuntimeError('Service returned invalid JSON.') from None
        if not r.ok:
            code=data.get('error',{}).get('code') if isinstance(data.get('error'),dict) else 'REQUEST_FAILED'
            raise RuntimeError(f'{name} returned HTTP {r.status_code} ({code}).')
        return data
    def login(self):
        username=self.username or self.values.get('SOC_DEMO_USERNAME') or input('Analyst username: ')
        password=self.password or self.values.get('SOC_DEMO_PASSWORD') or getpass.getpass('Analyst password: ')
        result=self.request('POST','central','/api/agent/session',{'username':username,'password':password})['data']
        if self.asset_id not in [a['id'] for a in result['assets']]:raise RuntimeError('Analyst is not scoped to the requested asset.')
        self.csrf=result['csrf_token'];self.password=None
    def wait(self,incident_id):
        deadline=time.monotonic()+self.timeout;last=None
        while time.monotonic()<deadline:
            items=self.request('GET','central','/api/agent/investigations?asset_id='+self.asset_id+'&page_size=100')['data']['items']
            choices=[r for r in items if r['incident_id']==incident_id]
            if choices:
                row=max(choices,key=lambda r:r['created_at']);last=row
                if row['status'] in {'COMPLETE','WAITING_APPROVAL','FAILED'}:
                    return self.request('GET','central','/api/agent/investigations/'+row['id'])['data']
            time.sleep(.5)
        return {'investigation':last,'wait_timed_out':True}
    def run(self,scenario,count=None,interval=.05,simulation_target=None,approval_action=None,execute=False):
        if scenario not in SCENARIOS:raise ValueError('Unknown scenario.')
        defaults={'normal':1,'auth':25,'web':5,'network':3,'cross':25,'agent':25,'approval':25}
        n=defaults[scenario] if count is None else count
        if not 1<=n<=50 or not .05<=interval<=5:raise ValueError('Count must be 1..50; timing must be .05..5 seconds.')
        if simulation_target:
            ip=ipaddress.ip_address(simulation_target)
            if self.asset['adapter']!='simulation' or not any(ip in ipaddress.ip_network(x) for x in self.asset.get('dedicated_ips',[])):
                raise ValueError('Simulation target must be an explicitly attested dedicated IP of this simulation asset.')
            source=str(ip)
        else:
            hexid=self.run_id.replace('-','')
            source=f'2001:db8:{hexid[:4]}:{hexid[4:8]}:{hexid[8:12]}:{hexid[12:16]}::{SCENARIOS.index(scenario)+1}'
        if approval_action and scenario!='approval':raise ValueError('Approval actions are limited to the explicit approval scenario.')
        if execute and (approval_action!='approve' or self.asset['adapter']!='simulation'):raise ValueError('Explicit simulation approval is required for this execution option.')
        nodes=['auth','web','network'] if scenario=='normal' else ['auth'] if scenario=='auth' else ['web'] if scenario=='web' else ['network'] if scenario=='network' else ['network','auth','web']
        report={'run_id':self.run_id,'synthetic':True,'scenario':scenario,'asset_id':self.asset_id,'source_ip':source,
            'network_test':'Synthetic flow features only; no packet capture or external traffic.',
            'expected':'No unjustified critical incident.' if scenario=='normal' else 'Meaningful detections, bounded incident escalation and an eligible persisted agent outcome; protected targets must not be blocked.',
            'observations':[],'incidents':[]}
        for node in nodes:
            amount=n if scenario in ('normal','auth','web','network') else (3 if node=='network' else 5 if node=='web' else n)
            for index in range(amount):
                payload=event(node,source,index,self.run_id,scenario=='normal');payload['asset_context']=self.context
                response=self.request('POST',node,'/api/'+node+'-event',payload,token=True)
                stored=response.get('soc',{}).get('result')
                if not stored:raise RuntimeError('Node did not return verified central ingestion details.')
                detection=stored['detection'];incident=stored.get('incident')
                report['observations'].append({'node':node,'detection_id':detection['id'],'event_id':detection['event_id'],
                    'prediction':detection['prediction'],'risk_score':detection['risk_score'],'rules':detection['triggered_rules'],
                    'feature_count':len(response['features']),'incident_id':incident['id'] if incident else None,
                    'correlation_score':stored['correlation']['correlation_risk_score'],'severity':stored['correlation']['severity']})
                if incident and incident['id'] not in report['incidents']:report['incidents'].append(incident['id'])
                time.sleep(interval)
        report['event_count']=len(report['observations'])
        if self.csrf and report['incidents']:
            detail=self.wait(report['incidents'][-1]);job=detail.get('investigation')
            report['investigation']={k:job.get(k) for k in ('id','status','attempts')} if job else None
            report['wait_timed_out']=detail.get('wait_timed_out',False)
            if job and job.get('state',{}).get('error'):report['investigation']['error']=job['state']['error']
            decision=detail.get('decision')
            if decision:report['decision']={'action':decision['action'],'reasoning':decision['result']['analysis']['reasoning'],'provider':decision['result'].get('reasoning_provider')}
            approval=detail.get('approval')
            if approval_action and approval and approval['status']=='PENDING':
                result=self.request('POST','central','/api/agent/approvals/'+approval['id']+'/'+approval_action,{'reason':'Controlled synthetic demonstration '+self.run_id})['data']
                report['approval_status']=result['status']
                if execute:
                    receipt=self.request('POST','central','/api/agent/approvals/'+approval['id']+'/execute',{})['data']
                    report['execution']={'id':receipt['id'],'status':receipt['status'],'simulated':receipt['detail'].get('simulated'),'enforced':receipt['detail'].get('enforced')}
            elif scenario=='approval':report['approval_outcome']='No pending block proposal. Policy refusal or a different model recommendation is preserved.'
        return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--scenario',choices=SCENARIOS+['all'],default='normal');p.add_argument('--profile',default='default');p.add_argument('--asset',default='local-soc');p.add_argument('--count',type=int);p.add_argument('--interval',type=float,default=.05);p.add_argument('--timeout',type=int,default=90);p.add_argument('--simulation-target');p.add_argument('--approval-action',choices=['approve','reject']);p.add_argument('--execute-simulation',action='store_true');p.add_argument('--no-agent-wait',action='store_true');args=p.parse_args()
    if not 1<=args.timeout<=300:raise SystemExit('Timeout must be 1..300 seconds.')
    tool=None
    try:
        tool=Demo(args.profile,args.asset,args.timeout)
        if not args.no_agent_wait:tool.login()
        results=[]
        for scenario in SCENARIOS if args.scenario=='all' else [args.scenario]:
            results.append(tool.run(scenario,args.count,args.interval,args.simulation_target,args.approval_action,args.execute_simulation))
        target=ROOT/'logs'/('demo-'+tool.run_id+'.json');target.write_text(json.dumps(results,indent=2))
        print(json.dumps(results,indent=2));print('Report:',target)
        return 1 if any(r.get('wait_timed_out') or (r.get('investigation') or {}).get('status')=='FAILED' for r in results) else 0
    except (ValueError,RuntimeError,OSError,requests.RequestException) as error:
        # Request errors can contain URLs, but never include Authorization or credentials.
        print('Demo failed: '+(str(error) if isinstance(error,(ValueError,RuntimeError)) else 'Verify the managed services and local configuration.'),file=sys.stderr);return 1
    finally:
        if tool:tool.session.close()

if __name__=='__main__':raise SystemExit(main())
