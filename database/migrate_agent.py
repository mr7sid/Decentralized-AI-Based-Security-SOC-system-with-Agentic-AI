"""Explicit transactional migration of AGENT tables only. Never reads .env."""
import argparse
import os
from sqlalchemy import create_engine, inspect, select, func, text
from backend.agent.storage import guard_url, transaction, metadata

def upgrade(connection):
    # Refuse existing tables with incompatible columns instead of altering them.
    inspector = inspect(connection)
    for name, table in metadata.tables.items():
        if inspector.has_table(name):
            if inspector.get_pk_constraint(name).get('constrained_columns')!=['id']:
                raise RuntimeError('Incompatible agent primary key: '+name)
            actual = {c['name']: c for c in inspector.get_columns(name)}
            for column in table.c:
                if column.name not in actual or actual[column.name]['nullable'] != column.nullable:
                    raise RuntimeError('Incompatible existing agent table: ' + name)
                from backend.readiness import _type_name
                if _type_name(actual[column.name]['type'],connection.dialect) != _type_name(column.type,connection.dialect):
                    raise RuntimeError('Incompatible existing agent column: ' + name)
    metadata.create_all(connection, checkfirst=True)
    for table in metadata.tables.values():
        for index in table.indexes: index.create(connection,checkfirst=True)
    # Require our named unique/check contracts on reruns too.
    for name, table in metadata.tables.items():
        actual = {tuple(x['column_names']) for x in inspect(connection).get_unique_constraints(name)}
        for constraint in table.constraints:
            from sqlalchemy import UniqueConstraint
            if isinstance(constraint, UniqueConstraint) and tuple(c.name for c in constraint.columns) not in actual:
                raise RuntimeError('Missing agent uniqueness constraint: ' + name)

def downgrade(connection):
    if os.getenv('AGENT_ALLOW_EMPTY_ROLLBACK') != '1':
        raise RuntimeError('Rollback disabled: disable AGENT_ENABLED first; preserve audit records.')
    for table in metadata.tables.values():
        if inspect(connection).has_table(table.name) and connection.execute(select(func.count()).select_from(table)).scalar():
            raise RuntimeError('Rollback refuses to remove stored agent/audit records.')
    metadata.drop_all(connection, checkfirst=True)

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--rollback-empty',action='store_true'); args=parser.parse_args()
    url=os.environ.get('SOC_AGENT_DATABASE_URL')
    if not url: raise SystemExit('Set SOC_AGENT_DATABASE_URL explicitly; no .env is loaded.')
    engine=create_engine(url,connect_args={'connect_timeout':3})
    try:
        guard_url(engine.url)
        with transaction(engine,migration=True) as connection:
            connection.execute(text("SELECT pg_advisory_xact_lock(731945218)"))
            (downgrade if args.rollback_empty else upgrade)(connection)
        print('Agent migration committed; existing SOC tables and records untouched.')
    finally: engine.dispose()
if __name__=='__main__': main()
