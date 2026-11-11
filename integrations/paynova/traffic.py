"""Bounded, loopback-only PayNova demo client; never trusts an IP header."""
import argparse
import hashlib
import hmac
import json
from pathlib import Path
from urllib.parse import urlencode
from uuid import uuid4
import urllib3
from dotenv import dotenv_values


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['check','attack'])
    parser.add_argument('--port',type=int,default=5001)
    parser.add_argument('--source',choices=['127.0.0.1','127.0.0.2','127.0.0.3'],default='127.0.0.2')
    parser.add_argument('--paynova-root',type=Path,default=Path('D:/PayNova'))
    args=parser.parse_args()
    if not 1024<=args.port<=65535 or args.port==5432:raise SystemExit('Invalid local PayNova port.')
    if args.action=='attack' and args.source!='127.0.0.2':raise SystemExit('Only the dedicated test peer may generate demo attacks.')
    config=dotenv_values(args.paynova_root/'.env');key=config.get('PAYNOVA_ENFORCEMENT_KEY','')
    if config.get('PAYNOVA_SOC_ENABLED')!='1' or len(key)<48:raise SystemExit('Provision the PayNova local integration first.')
    nonce=str(uuid4());origin=f'http://127.0.0.1:{args.port}'
    with urllib3.PoolManager(source_address=(args.source,0),retries=False,timeout=urllib3.Timeout(connect=1,read=10)) as http:
        r=http.request('GET',origin+'/_soc/access-probe?nonce='+nonce,redirect=False)
        if len(r.data)>8192:raise SystemExit('Unexpected PayNova response.')
        data=json.loads(r.data);supplied=data.pop('signature','')
        encoded=json.dumps(data,sort_keys=True,separators=(',',':')).encode()
        if (data.get('asset_id')!=config.get('PAYNOVA_ASSET_ID') or data.get('source_ip')!=args.source or data.get('nonce')!=nonce
                or not hmac.compare_digest(supplied,hmac.new(key.encode(),encoded,hashlib.sha256).hexdigest())):
            raise SystemExit('PayNova did not authenticate the expected real socket identity.')
        status=http.request('GET',origin+'/login',redirect=False).status
        print(f'Actual socket source {args.source}; PayNova /login HTTP {status}; signed enforcement blocked={data["blocked"]}.')
        if args.action=='attack':
            if status!=200:raise SystemExit('PayNova is not accessible; no attack batch was sent.')
            for _ in range(6):
                login=http.request('POST',origin+'/login',body=urlencode(dict(email='controlled-test@example.invalid',password='intentional-wrong-password')),
                    headers={'Content-Type':'application/x-www-form-urlencoded'},redirect=False)
                injection=http.request('GET',origin+'/login?'+urlencode(dict(q="' UNION SELECT password FROM users --")),redirect=False)
                if login.status!=200 or injection.status!=200:raise SystemExit('Unexpected response; stopped the bounded batch.')
            print('Sent exactly six failed logins and six injection-pattern requests to local PayNova. No external traffic or packet capture.')
            print('Stop test-client traffic before investigation/approval: new evidence can legitimately invalidate an older approval.')


if __name__=='__main__':main()
