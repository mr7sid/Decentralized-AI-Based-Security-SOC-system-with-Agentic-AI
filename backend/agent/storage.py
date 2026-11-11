"""Agent-only metadata and guarded transactions; never initializes SOC tables."""
from contextlib import contextmanager
from datetime import datetime, timezone
import os
from sqlalchemy import (MetaData, Table, Column, String, Integer, Float, Boolean,
                        DateTime, JSON, Text, UniqueConstraint, CheckConstraint, Index, text)

CLONE = 'fyp_soc_phase6c_20261025_173838_02034dc7'
metadata = MetaData()
def stamp(): return datetime.now(timezone.utc)
def table(name, *columns, **kw):
    return Table('agent_' + name, metadata, Column('id', String(36), primary_key=True), *columns, **kw)
jobs = table('investigations', Column('incident_id', Integer, nullable=False), Column('asset_id', String(64), nullable=False),
    Column('fingerprint', String(64), nullable=False), Column('status', String(30), nullable=False),
    Column('state', JSON, nullable=False), Column('created_at', DateTime(timezone=True), nullable=False),
    Column('updated_at', DateTime(timezone=True), nullable=False), Column('lease_until', DateTime(timezone=True)),
    Column('owner', String(36)), Column('attempts', Integer, nullable=False, default=0),
    UniqueConstraint('incident_id', 'asset_id', 'fingerprint', name='uq_agent_investigation_version'))
decisions = table('decisions', Column('investigation_id', String(36), nullable=False, unique=True),
    Column('action', String(20), nullable=False), Column('result', JSON, nullable=False),
    Column('created_at', DateTime(timezone=True), nullable=False),
    CheckConstraint("action IN ('MONITOR','ALERT','REQUEST_BLOCK')", name='ck_agent_action'))
approvals = table('approvals', Column('investigation_id', String(36), nullable=False, unique=True),
    Column('incident_id', Integer, nullable=False), Column('asset_id', String(64), nullable=False),
    Column('target_ip', String(45), nullable=False), Column('fingerprint', String(64), nullable=False),
    Column('status', String(20), nullable=False), Column('reason', Text, nullable=False), Column('actor', String(100)),
    Column('decided_at', DateTime(timezone=True)), Column('created_at', DateTime(timezone=True), nullable=False),
    Column('expires_at', DateTime(timezone=True), nullable=False), Column('block_seconds', Integer, nullable=False),
    Column('asset_digest', String(64), nullable=False),
    CheckConstraint("status IN ('PENDING','APPROVED','REJECTED','EXPIRED','EXECUTED')", name='ck_agent_approval_state'))
executions = table('executions', Column('approval_id', String(36), nullable=False, unique=True),
    Column('asset_id', String(64), nullable=False), Column('target_ip', String(45), nullable=False),
    Column('status', String(20), nullable=False), Column('adapter', String(30), nullable=False),
    Column('detail', JSON, nullable=False), Column('created_at', DateTime(timezone=True), nullable=False))
blocks = table('blocks', Column('asset_id', String(64), nullable=False), Column('target_ip', String(45), nullable=False),
    Column('approval_id', String(36), nullable=False), Column('status', String(20), nullable=False),
    Column('expires_at', DateTime(timezone=True), nullable=False), Column('updated_at', DateTime(timezone=True), nullable=False),
    UniqueConstraint('asset_id','target_ip',name='uq_agent_asset_ip'))
audit = table('audit', Column('asset_id', String(64), nullable=False), Column('entity_id', String(36), nullable=False),
    Column('actor', String(100), nullable=False), Column('event', String(60), nullable=False),
    Column('detail', JSON, nullable=False), Column('created_at', DateTime(timezone=True), nullable=False))
bindings = table('asset_evidence', Column('asset_id', String(64), nullable=False), Column('detection_id', Integer, nullable=False),
    Column('actor', String(100), nullable=False), Column('created_at', DateTime(timezone=True), nullable=False),
    UniqueConstraint('asset_id','detection_id',name='uq_agent_asset_evidence'))
attempts = table('login_attempts', Column('failures', Integer, nullable=False), Column('window_start', DateTime(timezone=True), nullable=False))
Index('ix_agent_queue_status_created',jobs.c.status,jobs.c.created_at)
Index('ix_agent_jobs_asset_updated',jobs.c.asset_id,jobs.c.updated_at)
Index('ix_agent_approval_expiry',approvals.c.status,approvals.c.expires_at)
Index('ix_agent_block_expiry',blocks.c.status,blocks.c.expires_at)
Index('ix_agent_audit_entity',audit.c.asset_id,audit.c.entity_id,audit.c.created_at)

def guard_url(url):
    if set(url.query) & {'host','hostaddr','port','dbname','database','service','servicefile'}:
        raise RuntimeError('Connection query parameters must not override the guarded database target.')
    expected = os.getenv('AGENT_DATABASE_NAME', CLONE)
    if url.get_backend_name() != 'postgresql' or url.host != '127.0.0.1' or url.database == 'fyp_soc':
        raise RuntimeError('Agent requires an explicitly isolated local PostgreSQL target.')
    temporary = url.database and url.database.startswith(('soc_agent_test_', 'soc_phase5_test_')) and url.port != 5432
    if not temporary and (url.database != CLONE or expected != CLONE or url.port != 5432):
        raise RuntimeError('Agent database identity not authorized.')

def require_runtime_permissions(connection):
    row=connection.execute(text("SELECT rolsuper,rolcreatedb,rolcreaterole FROM pg_roles WHERE rolname=current_user")).one()
    if any(row): raise RuntimeError('Agent runtime requires a non-administrative database role.')
    for name in ('detections','incidents'):
        writable=connection.execute(text("SELECT has_table_privilege(current_user,:table,'INSERT,UPDATE,DELETE,TRUNCATE')"),{'table':name}).scalar()
        if writable: raise RuntimeError('Agent runtime must not have SOC-record write privileges.')
    if connection.execute(text("SELECT has_table_privilege(current_user,'agent_audit','UPDATE,DELETE,TRUNCATE')")).scalar():
        raise RuntimeError('Agent audit storage must be append-only for the runtime role.')

@contextmanager
def transaction(engine, readonly=False, migration=False):
    guard_url(engine.url)  # Reject production BEFORE opening any connection.
    with engine.connect() as connection:
        with connection.begin():
            connection.execute(text('SET LOCAL statement_timeout = 3000'))
            connection.execute(text('SET LOCAL lock_timeout = 2000'))
            connection.execute(text("SET LOCAL timezone = 'UTC'"))
            if readonly: connection.execute(text('SET TRANSACTION READ ONLY'))
            actual = connection.execute(text('SELECT current_database()')).scalar_one()
            if actual != engine.url.database: raise RuntimeError('Resolved database identity changed.')
            # Test-only administrator bypass is limited to a newly created,
            # random private schema. It can never apply to public/source data.
            from backend.testing.safety import private_test_schema
            isolated_schema = (os.getenv('SOC_TEST_CLONE_SCHEMAS') == '1'
                               and private_test_schema(connection.execute(text('SELECT current_schema()')).scalar()))
            if actual==CLONE and not migration and not isolated_schema: require_runtime_permissions(connection)
            yield connection

def mapping(connection, query):
    value = connection.execute(query).mappings().first()
    return dict(value) if value else None
