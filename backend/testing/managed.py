"""One-command lifecycle. Starts no database server and never targets fyp_soc."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from uuid import uuid4

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'logs'/'agent_dependencies')]
from backend.testing.safety import clone_target,private_test_schema
from backend.agent.storage import CLONE


def paths(profile):
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,48}',profile): raise ValueError('Invalid managed profile.')
    directory=ROOT/'logs'/'managed-soc'/profile
    directory.mkdir(parents=True,exist_ok=True)
    return directory,directory/'processes.json'


def process_token(pid):
    """Windows kernel creation time prevents a reused PID being killed."""
    from ctypes import wintypes
    api=ctypes.WinDLL('kernel32',use_last_error=True)
    api.OpenProcess.restype=wintypes.HANDLE
    api.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
    api.GetProcessTimes.argtypes=[wintypes.HANDLE]+[ctypes.POINTER(wintypes.FILETIME)]*4
    api.GetExitCodeProcess.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.DWORD)]
    api.CloseHandle.argtypes=[wintypes.HANDLE]
    handle=api.OpenProcess(0x1000,False,int(pid))
    if not handle:return None
    try:
        exit_code=wintypes.DWORD()
        if not api.GetExitCodeProcess(handle,ctypes.byref(exit_code)) or exit_code.value!=259:return None
        created,exited,kernel,user=[wintypes.FILETIME() for _ in range(4)]
        if not api.GetProcessTimes(handle,ctypes.byref(created),ctypes.byref(exited),ctypes.byref(kernel),ctypes.byref(user)):return None
        return (created.dwHighDateTime<<32)|created.dwLowDateTime
    finally:api.CloseHandle(handle)


def write(path,value):
    temporary=path.with_suffix('.tmp');temporary.write_text(json.dumps(value,indent=2))
    for attempt in range(6):
        try:temporary.replace(path);return
        except PermissionError:
            if attempt==5:raise
            time.sleep(.05)


def stop(profile):
    _,path=paths(profile)
    if not path.exists():print('No managed SOC processes recorded. PostgreSQL was not stopped.');return 0
    state=json.loads(path.read_text());remaining=[]
    for record in reversed(state['processes']):
        alive=False
        for entry in reversed(record['identities']):
            actual=process_token(entry['pid'])
            if actual is None:continue
            if actual!=entry['token']:
                print('[SKIPPED] Reused PID; refusing to terminate unrelated process.');continue
            subprocess.run(['taskkill.exe','/PID',str(entry['pid']),'/T','/F'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW)
            deadline=time.monotonic()+5
            while process_token(entry['pid'])==entry['token'] and time.monotonic()<deadline:time.sleep(.1)
            alive=alive or process_token(entry['pid'])==entry['token']
        print(('[FAILED] ' if alive else '[STOPPED] ')+record['name'])
        if alive:remaining.append(record)
    state['processes']=remaining;state['ready']=False
    write(path,state)
    if not remaining:path.unlink()
    print('PostgreSQL and unrelated processes were not stopped.')
    return 1 if remaining else 0


def environment(args):
    from dotenv import dotenv_values
    values={**{k:v for k,v in dotenv_values(ROOT/'.env').items() if v is not None},**os.environ}
    values.update(DB_HOST='127.0.0.1',DB_PORT='5432',DB_NAME=CLONE,AGENT_DATABASE_NAME=CLONE,
        AGENT_ENABLED='1',AGENT_AUTO_INVESTIGATE='0' if args.manual_only else '1',FLASK_DEBUG='0',
        PYTHONPATH=str(ROOT/'logs'/'agent_dependencies')+os.pathsep+str(ROOT),PYTHON_DOTENV_DISABLED='1')
    values.pop('PGOPTIONS',None)
    if args.schema:
        if not private_test_schema(args.schema):raise ValueError('Only a private test schema may be selected.')
        values['SOC_RUNTIME_SCHEMA']=args.schema;values['PGOPTIONS']='-csearch_path='+args.schema
    clone_target(values.get('SOC_AGENT_DATABASE_URL',''))
    ports=dict(zip(['central','auth','web','network','frontend'],[args.base_port,args.base_port+2,args.base_port+3,args.base_port+4,args.frontend_port]))
    if len(set(ports.values()))!=5 or any(not 1024<=p<=65535 or p==5432 for p in ports.values()):raise ValueError('Invalid or overlapping service ports.')
    values.update(SOC_CENTRAL_PORT=str(ports['central']),SOC_NETWORK_PORT=str(ports['network']),
        DASHBOARD_FRONTEND_ORIGINS=','.join('http://'+host+':'+str(ports['frontend']) for host in ('127.0.0.1','localhost')),DASHBOARD_PROBE_TIMEOUT='.5',
        VITE_SOC_BACKEND_PORT=str(ports['central']))
    for name,port in [('AUTHENTICATION',ports['auth']),('NETWORK',ports['network']),('WEB',ports['web'])]:
        values['DASHBOARD_'+name+'_NODE_HEALTH_URL']=f'http://127.0.0.1:{port}/health'
    return values,ports


def preflight(values):
    from sqlalchemy import create_engine,URL,text,select
    from backend.agent.storage import jobs,require_runtime_permissions
    from backend.agent.config import load_settings
    from unittest.mock import patch
    with patch.dict(os.environ,values,clear=True):
        config=load_settings()
        from backend.correlation.escalation import sustained_floor
        from datetime import datetime,timezone
        sustained_floor([],datetime.now(timezone.utc)) # Validate policy settings before any service starts.
    if not config['auth_ready']:raise RuntimeError('Configure agent users and a strong session secret before startup.')
    central=URL.create('postgresql',username=values.get('DB_USER'),password=values.get('DB_PASSWORD'),host='127.0.0.1',port=5432,database=CLONE)
    clone_target(central)
    options={'connect_timeout':3}
    if values.get('PGOPTIONS'):options['options']=values['PGOPTIONS']
    for name,url in [('central',central),('agent',values['SOC_AGENT_DATABASE_URL'])]:
        engine=create_engine(url,connect_args=options)
        try:
            with engine.connect() as c,c.begin():
                c.execute(text('SET TRANSACTION READ ONLY'));c.execute(text('SET LOCAL statement_timeout=3000'))
                if c.execute(text('SELECT current_database()')).scalar()!=CLONE:raise RuntimeError('Resolved target mismatch.')
                c.execute(text('SELECT id FROM detections LIMIT 0'));c.execute(text('SELECT id FROM incidents LIMIT 0'))
                c.execute(select(jobs.c.id).limit(0))
                if name=='agent':require_runtime_permissions(c)
        finally:engine.dispose()
    print('[READY] PostgreSQL clone, SOC schema and least-privilege agent storage verified.')


def start(args):
    directory,registry=paths(args.profile)
    if registry.exists():
        old=json.loads(registry.read_text())
        if old.get('ready') and all(all(process_token(x['pid'])==x['token'] for x in r['identities']) for r in old['processes']):
            print('This managed profile is already running; no duplicate processes started.');return status(args.profile)
        raise RuntimeError('A partial/stale managed record exists. Run the matching stop command first.')
    values,ports=environment(args)
    preflight(values)
    for port in ports.values():
        with socket.socket() as probe:
            try:probe.bind(('127.0.0.1',port))
            except OSError:raise RuntimeError(f'Port {port} is occupied; no unrelated process will be stopped.') from None
    if args.capture:
        if not ctypes.windll.shell32.IsUserAnAdmin():raise RuntimeError('Live capture requires explicit elevated permission and Npcap. Capture remains disabled.')
        import importlib.util
        if not importlib.util.find_spec('scapy'):raise RuntimeError('Scapy/Npcap is unavailable; omit --capture.')
    python=ROOT/'venv'/'Scripts'/'python.exe'
    if not python.is_file() or not (ROOT/'frontend'/'node_modules').is_dir():raise RuntimeError('Install existing Python/frontend dependencies before startup.')
    lock=directory/'start.lock'
    with lock.open('x') as startup_lock:
        startup_lock.close()
        state={'profile':args.profile,'database':CLONE,'schema':args.schema or 'public','ports':ports,'processes':[],'ready':False,'run_id':str(uuid4()),'collector_enabled':args.capture}
        write(registry,state)
        try:
            for name in ['central','auth','web','network','worker','frontend']+(['collector'] if args.capture else []):
                manifest=directory/(name+'-'+state['run_id']+'.json')
                heartbeat=directory/('worker-'+state['run_id']+'.heartbeat.json')
                env=dict(values,SOC_WORKER_HEARTBEAT=str(heartbeat))
                if name=='frontend':
                    cmd=['cmd.exe','/d','/c',f'npm.cmd run dev -- --host 127.0.0.1 --port {ports["frontend"]} --strictPort'];cwd=ROOT/'frontend'
                else:
                    cmd=[str(python),'-B','-u','-m','backend.testing.service',name,str(ports.get(name,0)),str(manifest)];cwd=ROOT
                with (directory/(name+'.out.log')).open('wb') as output,(directory/(name+'.err.log')).open('wb') as error:
                    process=subprocess.Popen(cmd,cwd=cwd,env=env,stdout=output,stderr=error,creationflags=subprocess.CREATE_NO_WINDOW)
                record={'name':name,'identities':[{'pid':process.pid,'token':process_token(process.pid)}]}
                state['processes'].append(record);write(registry,state)
                if name!='frontend':
                    deadline=time.monotonic()+30
                    while not manifest.exists() and process.poll() is None and time.monotonic()<deadline:time.sleep(.2)
                    if not manifest.exists():raise RuntimeError(name+' failed before configuration handshake. Check its private local log.')
                    confirmed=json.loads(manifest.read_text())
                    if confirmed['database']!=CLONE or confirmed['schema']!=state['schema']:raise RuntimeError('Service identity mismatch.')
                    actual=confirmed['pid']
                    if actual!=process.pid:record['identities'].append({'pid':actual,'token':process_token(actual)})
                    write(registry,state)
                print('[STARTED] '+name,flush=True)
            deadline=time.monotonic()+60
            checks={}
            while time.monotonic()<deadline:
                checks=readiness(state,directory)
                if all(checks.values()):break
                time.sleep(1)
            for name,ready in checks.items():print(('[READY] ' if ready else '[FAILED] ')+name)
            if not checks or not all(checks.values()):raise RuntimeError('Essential readiness checks failed; stopping only this managed run.')
            state['ready']=True;write(registry,state)
            print('Dashboard: http://127.0.0.1:'+str(ports['frontend']))
            print('Automatic investigation: '+('disabled' if args.manual_only else 'enabled; no automatic approval/execution'))
            if not args.capture:print('Live collector disabled: use --capture only with explicit packet-capture authorization.')
            return 0
        except Exception:
            stop(args.profile);raise
        finally:lock.unlink(missing_ok=True)


def readiness(state,directory):
    import requests
    session=requests.Session();session.trust_env=False;checks={}
    try:
        for name,path in [('central','/ready'),('auth','/health'),('web','/health'),('network','/health'),('frontend','/')]:
            try:
                r=session.get(f'http://127.0.0.1:{state["ports"][name]}'+path,timeout=1)
                checks[name]=r.status_code==200 and (name!='central' or r.json().get('status')=='ready')
            except (requests.RequestException,ValueError):checks[name]=False
        try:
            r=session.get(f'http://127.0.0.1:{state["ports"]["central"]}/api/agent/status',timeout=2).json()['data']
            checks['agent_storage_auth']=r['enabled'] and r['authentication_configured']
            heartbeat=directory/('worker-'+state['run_id']+'.heartbeat.json');h=json.loads(heartbeat.read_text())
            checks['worker']=h['database']==CLONE and time.time()-h['checked_at']<30
        except (requests.RequestException,ValueError,KeyError,OSError):checks['worker']=False
        # Readiness must exercise the browser's Origin boundary, not only
        # origin-free health requests. No credentials or mutations are needed.
        checks['frontend_origins']=True
        for host in ('127.0.0.1','localhost'):
            try:
                response=session.get(f'http://127.0.0.1:{state["ports"]["central"]}/api/agent/session',
                    headers={'Origin':f'http://{host}:{state["ports"]["frontend"]}'},timeout=2)
                accepted=response.status_code==200 and response.json().get('data',{}).get('authenticated') is False
                checks['frontend_origins']=checks['frontend_origins'] and accepted
            except (requests.RequestException,ValueError,KeyError):checks['frontend_origins']=False
        for record in state['processes']:
            checks[record['name']]=checks.get(record['name'],True) and all(process_token(x['pid'])==x['token'] for x in record['identities'])
        return checks
    finally:session.close()


def status(profile):
    directory,path=paths(profile)
    if not path.exists():print('Managed profile is stopped.');return 1
    state=json.loads(path.read_text());checks=readiness(state,directory)
    for name,value in checks.items():print(('[READY] ' if value else '[FAILED] ')+name)
    return 0 if all(checks.values()) else 1


def main():
    parser=argparse.ArgumentParser();parser.add_argument('command',choices=['start','stop','status']);parser.add_argument('--profile',default='default');parser.add_argument('--base-port',type=int,default=5000);parser.add_argument('--frontend-port',type=int,default=5173);parser.add_argument('--schema');parser.add_argument('--capture',action='store_true');parser.add_argument('--manual-only',action='store_true');args=parser.parse_args()
    if os.name!='nt':raise SystemExit('The managed lifecycle currently supports Windows only.')
    try:return start(args) if args.command=='start' else stop(args.profile) if args.command=='stop' else status(args.profile)
    except Exception as error:
        # Never echo database URLs, SDK errors, or configuration values.
        message=str(error) if isinstance(error,(RuntimeError,ValueError,FileExistsError)) else 'Check PostgreSQL availability, explicit clone credentials, privileges and local service logs.'
        print('[FAILED] '+message,file=sys.stderr);return 1

if __name__=='__main__':raise SystemExit(main())
