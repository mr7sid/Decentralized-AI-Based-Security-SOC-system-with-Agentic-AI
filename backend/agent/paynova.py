"""PayNova's single-authority block predicate and real socket verification.

No firewall, remote host, forwarded-IP override, or second blocklist exists.
"""
import hashlib
import hmac
import ipaddress
import json
from uuid import uuid4

CLIENT = '127.0.0.2'
PROTOCOL = 'paynova-soc-v1'


def validate_asset(asset):
    if asset.get('adapter') != 'paynova' or asset.get('authorized') is not True or asset.get('local_demo') is not True:
        raise ValueError('PayNova enforcement requires explicit local demo authorization.')
    if asset.get('demo_client_ip') != CLIENT or asset.get('dedicated_ips') != [CLIENT + '/32']:
        raise ValueError('PayNova demo can enforce only the explicitly dedicated 127.0.0.2 client.')
    if type(asset.get('probe_port')) is not int or not 1024 <= asset['probe_port'] <= 65535 or asset['probe_port'] == 5432:
        raise ValueError('PayNova requires a fixed local application probe port.')
    key = asset.get('enforcement_key', '')
    if not isinstance(key, str) or len(key) < 48 or not key.isascii():
        raise ValueError('A separate strong PayNova enforcement credential is required.')


def signature(data, key):
    return hmac.new(key.encode(), json.dumps(data, sort_keys=True, separators=(',', ':')).encode(), hashlib.sha256).hexdigest()


def probe(asset, asset_id, blocked):
    """Observe the actual protected PayNova handler using a distinct TCP peer."""
    import urllib3
    validate_asset(asset)
    nonce = str(uuid4())
    with urllib3.PoolManager(source_address=(CLIENT, 0), retries=False,
                             timeout=urllib3.Timeout(connect=1, read=2)) as http:
        response = http.request('GET', f'http://127.0.0.1:{asset["probe_port"]}/_soc/access-probe?nonce={nonce}',
                                redirect=False, preload_content=False)
        try:
            payload = json.loads(response.read(8193))
        finally:
            response.release_conn()
    supplied = payload.pop('signature', '')
    expected = dict(protocol=PROTOCOL, asset_id=asset_id, source_ip=CLIENT, blocked=blocked, nonce=nonce)
    if payload != expected or not isinstance(supplied, str) or not hmac.compare_digest(supplied, signature(payload, asset['enforcement_key'])):
        raise RuntimeError('PayNova did not authenticate the expected source and enforcement decision.')
    if response.status != (403 if blocked else 200):
        raise RuntimeError('PayNova access did not match the requested enforcement state.')
    return dict(http_status=response.status, source_ip=CLIENT, asset_id=asset_id, protocol=PROTOCOL)


def register_routes(bp):
    from flask import request, current_app, jsonify
    from backend.agent.auth import AgentError
    from backend.agent.storage import transaction
    from backend.agent.adapters import is_blocked

    @bp.get('/paynova/<asset_id>/decision')
    def decision(asset_id):
        # Server-to-server read only. No analyst cookie or write capability.
        asset = current_app.config['AGENT_SETTINGS']['assets'].get(asset_id, {})
        if asset.get('adapter') != 'paynova':
            raise AgentError('PayNova asset unavailable.', 404)
        validate_asset(asset)
        token = request.headers.get('X-PayNova-Key', '')
        if request.remote_addr != '127.0.0.1' or not token.isascii() or not hmac.compare_digest(token, asset['enforcement_key']):
            raise AgentError('PayNova service authentication required.', 403)
        if set(request.args) != {'ip'} or len(request.args.getlist('ip')) != 1:
            raise AgentError('One source IP is required.')
        try:
            source = str(ipaddress.ip_address(request.args['ip']))
        except ValueError:
            raise AgentError('Invalid source IP.') from None
        from backend.agent.routes import agent_engine
        with transaction(agent_engine(), readonly=True) as c:
            blocked = is_blocked(c, asset_id, source)
        data = dict(protocol=PROTOCOL, asset_id=asset_id, source_ip=source, blocked=blocked)
        return jsonify(data=data, signature=signature(data, asset['enforcement_key']))
