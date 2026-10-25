"""Local-development dashboard: isolated read-only connections, no ingestion calls."""

from datetime import datetime, timedelta, timezone
from functools import wraps
from ipaddress import ip_address
import math
import os
from urllib.parse import urlsplit
from uuid import UUID

from flask import Blueprint, current_app, jsonify, request
import requests
from sqlalchemy import cast, exists, func, or_, select, text
from sqlalchemy.exc import SQLAlchemyError

from backend.readiness import schema_issues
from database.db import db
from database.models import Detection, Incident

dashboard = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")
D, I = Detection.__table__, Incident.__table__
DETECTION_FIELDS = [c for c in D.c if c.name not in {"canonical_payload", "ingestion_result"}]
INCIDENT_FIELDS = [c for c in I.c if c.name not in {"description", "triggered_rules", "detection_ids"}]
NODES = {"authentication_node": 5002, "network_node": 5004, "web_node": 5003}


class APIError(Exception):
    def __init__(self, code, message, status=400, field=None):
        self.code, self.message, self.status, self.field = code, message, status, field


def error_response(error):
    body = dict(code=error.code, message=error.message)
    if error.field:
        body["details"] = dict(field=error.field)
    response = jsonify(error=body)
    response.status_code = error.status
    if error.status == 405:
        response.headers["Allow"] = "GET, OPTIONS"
    return response


def utc(value):
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def serialized(row):
    return {key: utc(value) if isinstance(value, datetime) else value for key, value in row.items()}


def invalid(field, message):
    raise APIError("INVALID_QUERY", message, field=field)


def register_dashboard(app):
    origins = tuple(x.strip() for x in os.getenv("DASHBOARD_FRONTEND_ORIGINS", "").split(",") if x.strip())
    # Neither client headers nor query parameters control the probe targets.
    app.config.setdefault("DASHBOARD_FRONTEND_ORIGINS", origins)
    app.config.setdefault("DASHBOARD_NODE_URLS", {
        node: os.getenv("DASHBOARD_" + node.upper() + "_HEALTH_URL", f"http://127.0.0.1:{port}/health")
        for node, port in NODES.items()
    })
    app.config.setdefault("DASHBOARD_PROBE_TIMEOUT", float(os.getenv("DASHBOARD_PROBE_TIMEOUT", "0.5")))
    app.config.setdefault("DASHBOARD_STATEMENT_TIMEOUT_MS", 3000)
    app.register_blueprint(dashboard)
    @app.before_request
    def dashboard_guard():
        if request.path == "/api/dashboard" or request.path.startswith("/api/dashboard/"):
            denied = local_access()
            if denied:
                return denied
            if request.method not in {"GET", "OPTIONS"}:
                return error_response(APIError("METHOD_NOT_ALLOWED", "Dashboard endpoints accept GET only.", 405))
    @app.errorhandler(404)
    def dashboard_not_found(error):
        if request.path == "/api/dashboard" or request.path.startswith("/api/dashboard/"):
            return error_response(APIError("NOT_FOUND", "Record or endpoint not found.", 404))
        return error


def local_access():
    try:
        local = ip_address(request.remote_addr or "").is_loopback
    except ValueError:
        local = False
    host = urlsplit(request.host_url).hostname
    if not local or host not in {"localhost", "127.0.0.1", "::1"}:
        return error_response(APIError("LOCAL_ACCESS_ONLY", "Dashboard access is limited to this machine.", 403))
    origin = request.headers.get("Origin")
    allowed = current_app.config.get("DASHBOARD_FRONTEND_ORIGINS", ())
    if origin and (origin not in allowed or origin == "null" or not local_origin(origin)):
        return error_response(APIError("ORIGIN_NOT_ALLOWED", "Frontend origin is not allowed.", 403))


def local_origin(value):
    try:
        parsed = urlsplit(value)
        return (parsed.scheme in {"http", "https"} and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
                and not parsed.username and not parsed.password and not parsed.path
                and not parsed.query and not parsed.fragment and parsed.port is not None)
    except ValueError:
        return False


@dashboard.after_request
def response_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.vary.add("Origin")
    origin = request.headers.get("Origin")
    if origin and origin in current_app.config.get("DASHBOARD_FRONTEND_ORIGINS", ()) and local_origin(origin):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Methods"] = "GET, OPTIONS"
    return response


@dashboard.errorhandler(405)
def method_error(error):
    return error_response(APIError("METHOD_NOT_ALLOWED", "Dashboard endpoints accept GET only.", 405))


def endpoint(allowed):
    def decorate(handler):
        @wraps(handler)
        def wrapped(**kwargs):
            try:
                for key in request.args:
                    if key not in allowed or len(request.args.getlist(key)) != 1:
                        invalid(key, "Unknown or repeated query parameter.")
                # A separate connection never autoflushes/commits an ingestion session.
                with db.engine.connect() as connection:
                    if connection.dialect.name != "postgresql":
                        raise APIError("DATABASE_UNAVAILABLE", "Dashboard requires PostgreSQL.", 503)
                    connection = connection.execution_options(isolation_level="REPEATABLE READ", postgresql_readonly=True)
                    with connection.begin():
                        timeout = max(100, min(int(current_app.config["DASHBOARD_STATEMENT_TIMEOUT_MS"]), 10000))
                        connection.execute(text("SELECT set_config('statement_timeout', :value, true)"), {"value": str(timeout)})
                        connection.execute(text("SELECT set_config('timezone', 'UTC', true)"))
                        if schema_issues(connection):
                            raise APIError("SCHEMA_NOT_READY", "Database schema is not ready.", 503)
                        filters = {}
                        data, extra = handler(connection, filters, **kwargs)
                        meta = dict(generated_at=utc(datetime.now(timezone.utc)), filters=filters, **extra)
                        response = jsonify(data=data, meta=meta)
                        # End even successful reads without committing a transaction.
                        connection.rollback()
                        return response
            except APIError as error:
                return error_response(error)
            except SQLAlchemyError:
                current_app.logger.warning("Dashboard database query unavailable")
                return error_response(APIError("DATABASE_UNAVAILABLE", "Dashboard data is unavailable.", 503))
            except Exception:
                current_app.logger.exception("Dashboard request failed")
                return error_response(APIError("INTERNAL_ERROR", "Dashboard request failed.", 500))
        return wrapped
    return decorate


def bounded_string(key, maximum):
    value = request.args.get(key)
    if value is not None and (not value or len(value) > maximum or "\x00" in value):
        invalid(key, f"{key} must contain between 1 and {maximum} characters.")
    return value


def integer(key, default, low, high):
    value = request.args.get(key, str(default))
    if not value.isascii() or not value.isdecimal() or len(value) > 9 or not low <= int(value) <= high:
        invalid(key, f"{key} must be an integer from {low} to {high}.")
    return int(value)


def dates(filters, default=False):
    now = datetime.now(timezone.utc)
    values = {}
    for key in ("from", "to"):
        raw = bounded_string(key, 64)
        if raw is not None:
            try:
                value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                if value.tzinfo is None:
                    raise ValueError()
                values[key] = value.astimezone(timezone.utc)
            except (ValueError, OverflowError):
                invalid(key, f"{key} must be an ISO timestamp with a timezone.")
    if default:
        values.setdefault("to", now)
        if "from" not in values:
            try:
                values["from"] = values["to"] - timedelta(hours=24)
            except OverflowError:
                invalid("to", "to is outside the supported date range.")
    if "from" in values and "to" in values and values["from"] >= values["to"]:
        invalid("from", "from must be earlier than to.")
    filters.update({key: utc(value) for key, value in values.items()})
    return values


def time_conditions(column, values):
    return ([column >= values["from"]] if "from" in values else []) + ([column < values["to"]] if "to" in values else [])


def conditions(table, filters):
    result = time_conditions(table.c.timestamp if table is D else table.c.alert_time, dates(filters))
    fields = {"source_ip": 45, "node": 50, "attack_type": 100} if table is D else {
        "source_ip": 45, "severity": 20, "status": 30, "verdict": 30, "node": 50}
    for name, maximum in fields.items():
        if name not in request.args:
            continue
        value = bounded_string(name, maximum)
        if name == "source_ip":
            try:
                ip_address(value)
            except ValueError:
                invalid(name, "source_ip must be a valid IP address.")
        if table is I and name == "node":
            elements = func.json_array_elements_text(I.c.nodes_involved).table_valued("value").alias("incident_nodes")
            result.append(exists(select(1).select_from(elements).where(elements.c.value == value)))
        else:
            result.append(table.c[name] == value)
        filters[name] = value
    if "q" in request.args:
        value = bounded_string("q", 200)
        columns = [table.c.source_ip, table.c.attack_type if table is D else table.c.alert_name]
        result.append(or_(*(column.icontains(value, autoescape=True) for column in columns)))
        filters["q"] = value
    if table is D:
        if "prediction" in request.args:
            filters["prediction"] = integer("prediction", 0, 0, 1)
            result.append(D.c.prediction == filters["prediction"])
        if "event_id" in request.args:
            try:
                value = str(UUID(bounded_string("event_id", 36)))
            except (ValueError, AttributeError):
                invalid("event_id", "event_id must be a UUID.")
            filters["event_id"] = value
            result.append(D.c.event_id == value)
        for name, operation in [("risk_min", D.c.risk_score.__ge__), ("risk_max", D.c.risk_score.__le__)]:
            if name in request.args:
                try:
                    value = float(bounded_string(name, 32))
                    if not math.isfinite(value) or not 0 <= value <= 100:
                        raise ValueError()
                except ValueError:
                    invalid(name, f"{name} must be between 0 and 100.")
                filters[name] = value
                result.append(operation(value))
        if filters.get("risk_min", 0) > filters.get("risk_max", 100):
            invalid("risk_min", "risk_min must not exceed risk_max.")
    return result


def page(connection, table, fields, where, filters, sorts, default):
    number, size = integer("page", 1, 1, 100000), integer("page_size", 25, 1, 100)
    sort, order = request.args.get("sort", default), request.args.get("order", "desc")
    if sort not in sorts:
        invalid("sort", "Unsupported sort field.")
    if order not in {"asc", "desc"}:
        invalid("order", "order must be asc or desc.")
    filters.update(sort=sort, order=order)
    total = connection.scalar(select(func.count()).select_from(table).where(*where))
    columns = [table.c[sort]] + ([] if sort == "id" else [table.c.id])
    ordering = [getattr(column, order)() for column in columns]
    rows = connection.execute(select(*fields).where(*where).order_by(*ordering).limit(size).offset((number - 1) * size)).mappings()
    return dict(items=[serialized(row) for row in rows]), dict(pagination=dict(
        page=number, page_size=size, total_items=total, total_pages=(total + size - 1) // size))


def record(connection, table, identifier, fields=None):
    if identifier < 1 or identifier > 2147483647:
        raise APIError("NOT_FOUND", "Record not found.", 404)
    row = connection.execute(select(*(fields if fields is not None else table.c)).where(table.c.id == identifier)).mappings().first()
    if row is None:
        raise APIError("NOT_FOUND", "Record not found.", 404)
    return row


def grouped(connection, table, column, where):
    rows = connection.execute(select(column, func.count()).where(*where).group_by(column).limit(1001)).all()
    if len(rows) > 1000:
        raise APIError("RESULT_LIMIT", "Too many groups; narrow the date range.", 503)
    return {str(key): count for key, count in rows}


@dashboard.get("/overview")
@endpoint({"from", "to"})
def overview(connection, filters):
    period = dates(filters, True)
    dw, iw = time_conditions(D.c.timestamp, period), time_conditions(I.c.alert_time, period)
    rules = func.json_array_length(D.c.triggered_rules) > 0
    row = connection.execute(select(func.count().label("total"),
        func.count().filter(D.c.prediction == 1).label("prediction_1"),
        func.count().filter(D.c.prediction == 0).label("prediction_0"),
        func.count().filter(rules).label("with_triggered_rules"),
        func.count(func.distinct(D.c.source_ip)).label("distinct_source_ips")).where(*dw)).mappings().one()
    incidents = connection.execute(select(func.count(), func.count().filter(I.c.status != "RESOLVED")).where(*iw)).one()
    return dict(detections=dict(row), incidents=dict(total=incidents[0], unresolved=incidents[1],
        by_status=grouped(connection, I, I.c.status, iw), by_severity=grouped(connection, I, I.c.severity, iw))), {}


INCIDENT_FILTERS = {"page", "page_size", "q", "source_ip", "severity", "status", "verdict", "node", "from", "to", "sort", "order"}
DETECTION_FILTERS = {"page", "page_size", "q", "source_ip", "node", "prediction", "attack_type", "event_id", "risk_min", "risk_max", "from", "to", "sort", "order"}


@dashboard.get("/incidents")
@endpoint(INCIDENT_FILTERS)
def incidents(connection, filters):
    return page(connection, I, INCIDENT_FIELDS, conditions(I, filters), filters,
                {"alert_time", "last_updated", "correlation_risk_score"}, "alert_time")


def evidence_ids(row):
    # Membership stays in SQL, avoiding a large client-supplied IN expression.
    values = func.json_array_elements_text(I.c.detection_ids).table_valued("value").alias("evidence")
    return select(cast(values.c.value, db.Integer)).select_from(I.join(values, text("true"))).where(I.c.id == row["id"])


@dashboard.get("/incidents/<int:incident_id>")
@endpoint(set())
def incident_detail(connection, filters, incident_id):
    row = record(connection, I, incident_id)
    available = connection.scalar(select(func.count()).select_from(D).where(D.c.id.in_(evidence_ids(row))))
    referenced = len(set(row["detection_ids"] or []))
    return dict(incident=serialized(row), related_detections=dict(referenced_count=referenced,
        available_count=available, missing_count=referenced - available), history=dict(available=False,
        items=[], reason="Incident changes are not stored as an audit history.")), {}


@dashboard.get("/incidents/<int:incident_id>/detections")
@endpoint({"page", "page_size", "node", "prediction", "from", "to"})
def incident_detections(connection, filters, incident_id):
    row = record(connection, I, incident_id, [I.c.id])
    where = conditions(D, filters) + [D.c.id.in_(evidence_ids(row))]
    return page(connection, D, DETECTION_FIELDS, where, filters, {"timestamp"}, "timestamp")


@dashboard.get("/detections")
@endpoint(DETECTION_FILTERS)
def detections(connection, filters):
    return page(connection, D, DETECTION_FIELDS, conditions(D, filters), filters,
                {"timestamp", "risk_score", "id"}, "timestamp")


@dashboard.get("/detections/<int:detection_id>")
@endpoint(set())
def detection_detail(connection, filters, detection_id):
    row = record(connection, D, detection_id)
    snapshot = row["ingestion_result"]
    correlation = snapshot.get("correlation") if isinstance(snapshot, dict) else None
    return dict(detection=serialized({c.name: row[c.name] for c in DETECTION_FIELDS}), correlation_at_ingestion=correlation), {}


def probe(node):
    target = current_app.config["DASHBOARD_NODE_URLS"].get(node)
    health = dict(status="not_configured", checked_at=utc(datetime.now(timezone.utc)), http_status=None)
    if not target:
        return health
    parsed = urlsplit(target)
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1", "localhost"}
            or parsed.username or parsed.password or parsed.path != "/health" or parsed.query or parsed.fragment):
        return health
    timeout = max(.05, min(float(current_app.config["DASHBOARD_PROBE_TIMEOUT"]), 2.0))
    health["status"] = "unreachable"
    try:
        with requests.Session() as session:
            session.trust_env = False
            with session.get(target, timeout=(timeout, timeout), allow_redirects=False, stream=True) as response:
                health["http_status"] = response.status_code
                health["status"] = "invalid_response"
                content = bytearray()
                for chunk in response.iter_content(chunk_size=1024):
                    content.extend(chunk)
                    if len(content) > 8192:
                        return health
                import json
                body = json.loads(content)
                if response.status_code == 200 and isinstance(body, dict) and body.get("service") == node and body.get("status") == "running":
                    health["status"] = "healthy"
    except (requests.RequestException, ValueError):
        pass
    return health


@dashboard.get("/nodes")
@endpoint({"from", "to"})
def nodes(connection, filters):
    where = time_conditions(D.c.timestamp, dates(filters, True))
    rows = connection.execute(select(D.c.node, func.count(), func.max(D.c.timestamp)).where(*where, D.c.node.in_(NODES)).group_by(D.c.node)).all()
    activity = {node: dict(detection_count=count, latest_event_timestamp=utc(latest)) for node, count, latest in rows}
    return dict(items=[dict(node=node, health=probe(node), stored_activity=activity.get(node,
        dict(detection_count=0, latest_event_timestamp=None)), telemetry_available=False) for node in NODES]), {}


@dashboard.get("/analytics/severity")
@endpoint({"from", "to"})
def severity(connection, filters):
    counts = grouped(connection, I, I.c.severity, time_conditions(I.c.alert_time, dates(filters, True)))
    names = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    names += sorted(set(counts) - set(names))
    return dict(basis="current_incident_severity", time_field="alert_time", total=sum(counts.values()),
                items=[dict(severity=name, count=counts.get(name, 0)) for name in names]), {}


@dashboard.get("/analytics/trends")
@endpoint({"from", "to", "interval"})
def trends(connection, filters):
    period = dates(filters, True)
    interval = request.args.get("interval", "hour")
    if interval not in {"hour", "day"}:
        invalid("interval", "interval must be hour or day.")
    filters["interval"] = interval
    step = timedelta(hours=1) if interval == "hour" else timedelta(days=1)
    start = period["from"].replace(minute=0, second=0, microsecond=0)
    if interval == "day":
        start = start.replace(hour=0)
    count = math.ceil((period["to"] - start) / step)
    if count > 1000:
        invalid("from", "Date range exceeds 1000 trend buckets.")
    buckets = {start + index * step: dict(bucket_start=utc(start + index * step),
        detections=dict(total=0, by_node={}), incidents_created=0, incidents_by_current_severity={}) for index in range(count)}
    for table, stamp, group in [(D, D.c.timestamp, D.c.node), (I, I.c.alert_time, I.c.severity)]:
        bucket = func.date_trunc(interval, stamp)
        rows = connection.execute(select(bucket, group, func.count()).where(*time_conditions(stamp, period))
                                  .group_by(bucket, group).limit(100001)).all()
        if len(rows) > 100000:
            raise APIError("RESULT_LIMIT", "Too many groups; narrow the date range.", 503)
        for when, key, number in rows:
            item = buckets[when]
            if table is D:
                item["detections"]["total"] += number
                item["detections"]["by_node"][key] = number
            else:
                item["incidents_created"] += number
                item["incidents_by_current_severity"][key] = number
    return dict(interval=interval, timezone="UTC", items=list(buckets.values())), {}
