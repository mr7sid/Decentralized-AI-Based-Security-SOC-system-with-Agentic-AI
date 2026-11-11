"""Explicit operator provisioning. Default is a credential-free dry run.

Does not connect to PostgreSQL, start services, or perform enforcement.
"""
import argparse
import json
from pathlib import Path
import secrets
import sys
from uuid import uuid4

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))


def main():
    from dotenv import dotenv_values,set_key
    from backend.testing.safety import clone_target
    parser=argparse.ArgumentParser()
    parser.add_argument('--analyst',required=True,help='Existing configured SOC analyst; roles are never elevated.')
    parser.add_argument('--paynova-root',type=Path,default=Path('D:/PayNova'))
    parser.add_argument('--apply',action='store_true')
    args=parser.parse_args()
    soc_path=ROOT/'.env';pay_path=args.paynova_root.resolve()/'.env'
    if not (args.paynova_root/'app.py').is_file() or not (args.paynova_root/'soc_integration.py').is_file():
        raise SystemExit('Install the PayNova integration hooks/module first.')
    values=dotenv_values(soc_path);clone_target(values.get('SOC_AGENT_DATABASE_URL',''))
    assets=json.loads(values.get('AGENT_ASSETS_JSON','{}'));users=json.loads(values.get('AGENT_USERS_JSON','{}'))
    user=users.get(args.analyst)
    if not user or not ('admin' in user.get('roles',[]) or {'investigator','approver','enforcer'}<=set(user.get('roles',[]))):
        raise SystemExit('Choose an existing analyst authorized to investigate, approve and enforce. No roles were changed.')
    previous=assets.get('paynova',{})
    if previous and previous.get('adapter')!='paynova':raise SystemExit('Refusing to replace a differently configured asset.')
    print('Target: existing isolated clone only; asset paynova; real TCP demo client 127.0.0.2; PayNova port 5001.')
    print('Will preserve all existing assets/users/roles/credentials and add paynova scope to the selected analyst.')
    print('No database connection, schema/data change, service startup or firewall operation is performed.')
    if not args.apply:print('Dry run only. Review, stop the local stack, then repeat with --apply to write both local .env files.');return
    import subprocess
    if subprocess.run(['git','check-ignore','--quiet',str(soc_path)],cwd=ROOT).returncode:
        raise SystemExit('Refusing to store credentials outside ignored SOC configuration.')
    asset=dict(authorized=True,adapter='paynova',local_demo=True,demo_client_ip='127.0.0.2',dedicated_ips=['127.0.0.2/32'],
        allowlist=['127.0.0.1/32'],shared_ips=[],event_source='controlled-paynova-http',probe_port=5001,
        ingestion_key=previous.get('ingestion_key') or secrets.token_urlsafe(48),enforcement_key=previous.get('enforcement_key') or secrets.token_urlsafe(48))
    from backend.agent.paynova import validate_asset
    validate_asset(asset);assets['paynova']=asset
    if 'paynova' not in user['assets']:user['assets'].append('paynova')
    pay_values=dotenv_values(pay_path)
    pay_update=dict(PAYNOVA_SOC_ENABLED='1',PAYNOVA_SOC_URL='http://127.0.0.1:5000',PAYNOVA_ASSET_ID='paynova',
        PAYNOVA_ENFORCEMENT_KEY=asset['enforcement_key'],PAYNOVA_INGESTION_KEY=asset['ingestion_key'],
        PAYNOVA_EVENT_SOURCE=asset['event_source'],PAYNOVA_RUN_ID=pay_values.get('PAYNOVA_RUN_ID') or str(uuid4()),
        PAYNOVA_TRUSTED_PROXIES='',AUTH_NODE_URL='http://127.0.0.1:5002/api/auth-event',WEB_NODE_URL='http://127.0.0.1:5003/api/web-event',PAYNOVA_DEBUG='0')
    # Do not print either old/new values. Existing database URLs and Groq keys stay unchanged.
    set_key(str(soc_path),'AGENT_ASSETS_JSON',json.dumps(assets,separators=(',',':')),quote_mode='always')
    set_key(str(soc_path),'AGENT_USERS_JSON',json.dumps(users,separators=(',',':')),quote_mode='always')
    for key,value in pay_update.items():set_key(str(pay_path),key,value,quote_mode='always')
    print('Both local configuration files updated. Secrets were not printed. Restart the guarded clone-backed SOC before PayNova.')


if __name__=='__main__':main()
