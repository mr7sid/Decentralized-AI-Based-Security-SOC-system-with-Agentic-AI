"""Preview by default. Explicit execution is metadata/count SELECTs in READ ONLY.

Do not run --run-read-only against the existing database without user approval.
Never imports the Flask app, creates tables, migrates, or prints credentials.
"""

import argparse
import json
import os
from pathlib import Path

from dotenv import dotenv_values
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import SQLAlchemyError


QUERIES = {
    "session": """SELECT current_database() AS database, current_schema() AS schema,
        current_setting('server_version') AS server_version,
        current_setting('transaction_read_only') AS read_only,
        current_setting('search_path') AS search_path,
        current_setting('TimeZone') AS timezone""",
    "tables": """SELECT n.nspname AS schema, c.relname AS table, c.relkind,
        c.relrowsecurity AS row_security,
        has_table_privilege(c.oid, 'SELECT') AS can_select,
        has_table_privilege(c.oid, 'INSERT') AS can_insert,
        has_table_privilege(c.oid, 'UPDATE') AS can_update
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r', 'p') AND n.nspname <> 'information_schema'
          AND n.nspname NOT LIKE 'pg_%' ORDER BY n.nspname, c.relname""",
    "columns": """SELECT table_schema, table_name, column_name, data_type, udt_name,
        character_maximum_length, is_nullable, column_default, is_identity
        FROM information_schema.columns
        WHERE table_name IN ('detections', 'incidents')
          AND table_schema <> 'information_schema' AND table_schema NOT LIKE 'pg_%'
        ORDER BY table_schema, table_name, ordinal_position""",
    "constraints": """SELECT n.nspname AS schema, t.relname AS table, c.conname,
        c.contype, c.convalidated, pg_get_constraintdef(c.oid) AS definition
        FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE t.relname IN ('detections', 'incidents')
          AND n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg_%'
        ORDER BY n.nspname, t.relname, c.conname""",
    "indexes": """SELECT schemaname, tablename, indexname, indexdef FROM pg_indexes
        WHERE tablename IN ('detections', 'incidents')
          AND schemaname <> 'information_schema' AND schemaname NOT LIKE 'pg_%'
        ORDER BY schemaname, tablename, indexname""",
}


def configured_target(path=None):
    values = dotenv_values(path or Path(__file__).resolve().parents[1] / ".env")
    def get(name):
        return os.environ.get(name, values.get(name))
    host, port, database = get("DB_HOST"), get("DB_PORT"), get("DB_NAME")
    if not host or not port or not database:
        raise ValueError("Host, port and database must be explicitly configured.")
    return URL.create("postgresql", username=get("DB_USER"), password=get("DB_PASSWORD"),
                      host=host, port=int(port), database=database)


def public_target(url):
    return dict(host=url.host, port=url.port, database=url.database,
                username_configured=bool(url.username), password_configured=bool(url.password))


def inspect_database(url):
    from backend.readiness import schema_issues
    engine = create_engine(url, connect_args={
        "connect_timeout": 5,
        "application_name": "soc_phase6b_readonly",
        "options": "-cdefault_transaction_read_only=on -cstatement_timeout=15000 -clock_timeout=3000",
    })
    try:
        with engine.connect().execution_options(isolation_level="REPEATABLE READ", postgresql_readonly=True) as connection:
            result = {name: [dict(row) for row in connection.execute(text(sql)).mappings()]
                      for name, sql in QUERIES.items()}
            result["counts"] = []
            quote = connection.dialect.identifier_preparer.quote
            for table in result["tables"]:
                item = dict(schema=table["schema"], table=table["table"], row_security=table["row_security"])
                if not table["can_select"]:
                    item["status"] = "select_not_permitted"
                else:
                    try:
                        with connection.begin_nested():
                            sql = f'SELECT count(*)::bigint AS row_count FROM {quote(table["schema"])}.{quote(table["table"])}'
                            item["row_count"] = connection.execute(text(sql)).scalar_one()
                    except SQLAlchemyError:
                        item["status"] = "count_failed_or_timed_out"
                result["counts"].append(item)
            result["schema_readiness_issues"] = schema_issues(connection)
            connection.rollback()
            return result
    finally:
        engine.dispose()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-read-only", action="store_true")
    parser.add_argument("--expected-host")
    parser.add_argument("--expected-port", type=int)
    parser.add_argument("--expected-database")
    args = parser.parse_args()
    try:
        url = configured_target()
        print(json.dumps(dict(target=public_target(url)), sort_keys=True))
        if not args.run_read_only:
            for name, sql in QUERIES.items():
                print(f"\n-- {name}\n{sql};")
            print('\n-- Per SELECT-permitted user table:\nSELECT count(*)::bigint AS row_count FROM "schema"."table";')
            print("\nExecution uses REPEATABLE READ READ ONLY, SAVEPOINTs for counts, then ROLLBACK.")
            print("No connection made. Use --run-read-only only after explicit approval.")
            return
        if (args.expected_host, args.expected_port, args.expected_database) != (url.host, url.port, url.database):
            raise ValueError("Explicit expected target must match configuration before connecting.")
        print(json.dumps(inspect_database(url), indent=2, default=str))
    except (ValueError, SQLAlchemyError):
        raise SystemExit("Inspection/configuration failed. Credentials and connection details withheld.") from None


if __name__ == "__main__":
    main()
