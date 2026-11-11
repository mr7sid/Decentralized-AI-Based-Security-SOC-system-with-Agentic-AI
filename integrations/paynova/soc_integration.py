"""PayNova request gate. Deploy alongside PayNova app.py; no write API.

The socket peer is authoritative unless the operator explicitly trusts a proxy.
Only SOC holds block-state write privileges. Failure to read policy is fail closed.
"""
import hashlib
import hmac
import ipaddress
import json
import os
from uuid import UUID, uuid4
from urllib.parse import urlsplit
import requests
from flask import request, g, jsonify, current_app

PROTOCOL = 'paynova-soc-v1'


def sign(data, key):
    return hmac.new(key.encode(), json.dumps(data, sort_keys=True, separators=(',', ':')).encode(), hashlib.sha256).hexdigest()


def client_ip():
    return getattr(g, 'soc_source_ip', request.remote_addr)


def event_options(payload):
    config = current_app.config.get('PAYNOVA_SOC')
    if not config:
        return {}
    payload.update(event_id=str(uuid4()), asset_context=dict(asset_id=config['asset_id'],
        event_source=config['event_source'], synthetic=True, run_id=config['run_id']))
    return {'Authorization': 'Bearer ' + config['ingestion_key']}


def resolve_source(peer, forwarded, trusted):
    """Walk from the trusted socket side; never select a leftmost spoofed IP."""
    address = ipaddress.ip_address(peer)
    def is_trusted(ip): return any(ip in network for network in trusted)
    if not is_trusted(address):
        return str(address)
    values = forwarded.split(',') if forwarded else []
    if not 1 <= len(values) <= 10:
        raise ValueError('Trusted proxy must supply a bounded address chain.')
    chain = [ipaddress.ip_address(value.strip()) for value in values]
    while chain and is_trusted(address):
        address = chain.pop()
    return str(address)


def install_soc(app):
    if os.getenv('PAYNOVA_SOC_ENABLED') != '1':
        return
    base = os.environ['PAYNOVA_SOC_URL'].rstrip('/')
    parsed = urlsplit(base)
    if parsed.scheme != 'http' or parsed.hostname != '127.0.0.1' or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path or not parsed.port or not 1024 <= parsed.port <= 65535 or parsed.port == 5432:
        raise RuntimeError('PayNova SOC URL must be an explicit loopback HTTP service.')
    config = dict(asset_id=os.environ['PAYNOVA_ASSET_ID'], key=os.environ['PAYNOVA_ENFORCEMENT_KEY'],
        ingestion_key=os.environ['PAYNOVA_INGESTION_KEY'], event_source=os.environ['PAYNOVA_EVENT_SOURCE'],
        run_id=str(UUID(os.environ['PAYNOVA_RUN_ID'])), base=base,
        trusted=[ipaddress.ip_network(value.strip()) for value in os.getenv('PAYNOVA_TRUSTED_PROXIES', '').split(',') if value.strip()])
    import re
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', config['asset_id']) or len(config['key']) < 48 or not config['key'].isascii() or len(config['ingestion_key']) < 32:
        raise RuntimeError('Explicit PayNova identity and credentials required.')
    app.config['PAYNOVA_SOC'] = config

    @app.before_request
    def soc_gate():
        try:
            g.soc_source_ip = resolve_source(request.remote_addr, request.headers.get('X-Forwarded-For', ''), config['trusted'])
        except ValueError:
            return jsonify(error='Invalid trusted proxy source chain.'), 400
        # The existing development record viewer is management, not public data.
        if request.path.startswith('/dev/'):
            token = request.headers.get('X-PayNova-Key', '')
            if request.remote_addr != '127.0.0.1' or not token.isascii() or not hmac.compare_digest(token, config['key']):
                return jsonify(error='Authenticated local developer management access only.'), 403
            return None  # Authenticated management stays available if SOC is down.
        http = requests.Session()
        http.trust_env = False
        try:
            response = http.get(config['base'] + '/api/agent/paynova/' + config['asset_id'] + '/decision',
                params={'ip': client_ip()}, headers={'X-PayNova-Key': config['key']}, timeout=(1, 2), allow_redirects=False)
            if response.status_code != 200 or len(response.content) > 8192:
                raise ValueError('Decision service unavailable.')
            envelope = response.json()
            data = envelope['data']
            expected = dict(protocol=PROTOCOL, asset_id=config['asset_id'], source_ip=client_ip(), blocked=data['blocked'])
            if type(data['blocked']) is not bool or data != expected or not hmac.compare_digest(envelope['signature'], sign(data, config['key'])):
                raise ValueError('Unauthenticated enforcement decision.')
        except (requests.RequestException, ValueError, KeyError, TypeError):
            return jsonify(error='Security policy verification unavailable.'), 503
        finally:
            http.close()
        if request.path == '/_soc/access-probe':
            try:
                nonce = str(UUID(request.args.get('nonce', '')))
            except ValueError:
                return jsonify(error='Probe nonce required.'), 400
            proof = dict(data, nonce=nonce)
            return jsonify(**proof, signature=sign(proof, config['key'])), 403 if data['blocked'] else 200
        if data['blocked']:
            return jsonify(error='Access denied by approved PayNova IP block.', asset_id=config['asset_id']), 403

    # An actual protected handler; interception happens in the same gate as all
    # normal application requests. It changes no state and exposes no secrets.
    @app.get('/_soc/access-probe')
    def access_probe():
        return jsonify(error='Security gate unavailable.'), 503
