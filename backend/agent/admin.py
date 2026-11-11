"""Operator helpers. No default credentials or implicit database selection."""
import argparse
import getpass
import json
import os

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('command',choices=['hash-password','check']); args=parser.parse_args()
    if args.command=='hash-password':
        password=getpass.getpass('New analyst password (12–128 characters): ')
        if not 12<=len(password)<=128 or password!=getpass.getpass('Confirm password: '): raise SystemExit('Password length or confirmation invalid.')
        from werkzeug.security import generate_password_hash
        print(generate_password_hash(password)); return
    from sqlalchemy import create_engine,select
    from backend.agent.storage import transaction,jobs,guard_url
    from backend.agent.config import load_settings
    url=os.getenv('SOC_AGENT_DATABASE_URL')
    if not url: raise SystemExit('Explicit SOC_AGENT_DATABASE_URL required.')
    settings=load_settings(); engine=create_engine(url,connect_args={'connect_timeout':3})
    try:
        guard_url(engine.url)
        with transaction(engine,readonly=True) as c: c.execute(select(jobs.c.id).limit(0))
        print(json.dumps(dict(database=engine.url.database,host=engine.url.host,port=engine.url.port,
            storage_ready=True,authentication_configured=settings['auth_ready'],automatic_investigation=settings['auto'],
            groq_configured=settings['allow_groq'] and bool(os.getenv('GROQ_API_KEY')))))
    finally: engine.dispose()
if __name__=='__main__': main()
