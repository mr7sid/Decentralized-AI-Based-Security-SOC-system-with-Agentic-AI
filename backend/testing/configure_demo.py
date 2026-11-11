"""Provision only an ingestion credential for an already authorized simulation asset."""
import argparse
import json
from pathlib import Path
import secrets
from dotenv import dotenv_values,set_key


def configure(path,asset_id):
    values=dotenv_values(path);assets=json.loads(values.get('AGENT_ASSETS_JSON','{}'))
    asset=assets.get(asset_id)
    if not asset or asset.get('authorized') is not True or asset.get('adapter')!='simulation':
        raise RuntimeError('Provisioning is limited to an existing explicitly authorized simulation asset.')
    if len(asset.get('ingestion_key',''))>=32:return False
    asset['ingestion_key']=secrets.token_urlsafe(48)
    set_key(str(path),'AGENT_ASSETS_JSON',json.dumps(assets,separators=(',',':')),quote_mode='always')
    return True


def main():
    p=argparse.ArgumentParser();p.add_argument('--asset',default='local-soc');args=p.parse_args()
    path=Path(__file__).resolve().parents[2]/'.env'
    import subprocess
    result=subprocess.run(['git','check-ignore','--quiet',str(path)],cwd=path.parent,capture_output=True)
    if result.returncode:raise SystemExit('Refusing to store an ingestion credential in a non-ignored .env file.')
    changed=configure(path,args.asset)
    print('Simulation ingestion credential '+('provisioned securely in ignored .env.' if changed else 'already configured; unchanged.'))
    print('Database target settings, analyst accounts and existing API keys were not changed.')

if __name__=='__main__':main()
