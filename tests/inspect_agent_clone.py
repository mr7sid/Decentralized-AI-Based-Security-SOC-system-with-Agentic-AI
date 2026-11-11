"""Read-only INC-6 fixture and source fingerprint capture; never targets fyp_soc.

Explicit --capture is required. No credentials or record contents are printed.
The private ignored fixture is for isolated replay, never Groq or source writes.
"""
import argparse
import hashlib
import json
from pathlib import Path
from datetime import datetime,timezone
from dotenv import dotenv_values
import psycopg2

CLONE='fyp_soc_phase6c_20261025_173838_02034dc7'
def capture(path):
    values=dotenv_values(Path(__file__).resolve().parents[1]/'.env')
    # Read credentials only; ignore ALL database target settings in dotenv.
    connection=psycopg2.connect(host='127.0.0.1',port=5432,dbname=CLONE,user=values.get('DB_USER'),password=values.get('DB_PASSWORD'),
        connect_timeout=3,options='-cdefault_transaction_read_only=on -cstatement_timeout=3000 -clock_timeout=2000 -ctimezone=UTC')
    try:
        connection.set_session(readonly=True,isolation_level='REPEATABLE READ')
        with connection.cursor() as c:
            c.execute('SELECT current_database(), current_setting(\'transaction_read_only\'),version()')
            database,readonly,version=c.fetchone()
            if database!=CLONE or readonly!='on': raise RuntimeError('Read-only clone target verification failed.')
            result=dict(target=dict(host='127.0.0.1',port=5432,database=database,readonly=True),version=version,tables={})
            for table in ['detections','incidents']:
                c.execute(f'SELECT to_jsonb(t)::text FROM "{table}" t ORDER BY id')
                rows=[r[0] for r in c.fetchall()]
                c.execute(f'SELECT last_value,is_called FROM "{table}_id_seq"')
                result['tables'][table]=dict(count=len(rows),sha256=hashlib.sha256('\n'.join(rows).encode()).hexdigest(),sequence=list(c.fetchone()))
            c.execute('SELECT to_jsonb(t) FROM incidents t WHERE id=6')
            row=c.fetchone(); result['incident_6']=row[0] if row else None
            result['linked_detections']=[]
            if row:
                ids=row[0].get('detection_ids') or []
                if len(ids)>100: ids=ids[:100]
                c.execute('SELECT to_jsonb(t)-\'canonical_payload\'-\'ingestion_result\' FROM detections t WHERE id=ANY(%s) ORDER BY id LIMIT 100',(ids,))
                result['linked_detections']=[r[0] for r in c.fetchall()]
        connection.rollback()
    finally: connection.close()
    path=Path(path).resolve(); root=Path(__file__).resolve().parents[1]/'logs'
    if root.resolve() not in path.parents: raise RuntimeError('Private capture must remain under ignored logs/.')
    path.write_text(json.dumps(result,indent=2),encoding='utf-8')
    print(json.dumps(dict(target=result['target'],counts={key:value['count'] for key,value in result['tables'].items()},incident_6_available=result['incident_6'] is not None,linked_evidence_count=len(result['linked_detections']))))
    return result
if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('--capture',required=True); args=parser.parse_args(); capture(args.capture)
