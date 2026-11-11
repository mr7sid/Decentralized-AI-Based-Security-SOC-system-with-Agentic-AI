"""Authenticated asset provenance for controlled node events, not IP inference.

No attribution is granted to legacy requests. Tokens stay in server settings;
the central service verifies a signature over the completed node detection.
"""
import hashlib
import hmac
import json
import os
from uuid import UUID


def assets():
    return json.loads(os.environ.get('AGENT_ASSETS_JSON', '{}'))


def definition(context, configured):
    if not isinstance(context, dict) or set(context) != {'asset_id', 'event_source', 'synthetic', 'run_id'}:
        raise ValueError('Invalid asset_context fields.')
    asset_id = context['asset_id']
    if not isinstance(asset_id, str) or not 1 <= len(asset_id) <= 64:
        raise ValueError('Invalid asset identity.')
    asset = configured.get(asset_id)
    if not asset or asset.get('authorized') is not True:
        raise ValueError('Asset is not authorized.')
    key = asset.get('ingestion_key', '')
    if not isinstance(key, str) or not 32 <= len(key) <= 256 or not key.isascii():
        raise ValueError('Asset ingestion credential is not configured.')
    if context['event_source'] != asset['event_source'] or context['synthetic'] is not True:
        raise ValueError('Controlled ingestion requires the configured synthetic event source.')
    try:
        if str(UUID(context['run_id'])) != context['run_id']: raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise ValueError('A canonical UUID demo run_id is required.') from None
    return asset, key


def accept_node_context(event, headers):
    context = event.get('asset_context')
    if context is None:
        return None
    _, key = definition(context, assets())
    token = headers.get('Authorization', '')
    if not isinstance(token,str) or not token.isascii() or not hmac.compare_digest(token, 'Bearer ' + key):
        raise ValueError('Asset ingestion authorization failed.')
    return dict(context)


def signature(payload, key):
    data = {k: v for k, v in payload.items() if k != 'asset_signature'}
    encoded = json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    return hmac.new(key.encode(), encoded, hashlib.sha256).hexdigest()


def sign_detection(detection, context):
    if context is not None:
        _, key = definition(context, assets())
        detection['asset_context'] = context
        detection['asset_signature'] = signature(detection, key)


def verify_detection(payload, configured):
    context = payload.get('asset_context')
    if context is None:
        if 'asset_signature' in payload: raise ValueError('Signature without asset identity.')
        return None
    _, key = definition(context, configured)
    supplied = payload.get('asset_signature')
    if not isinstance(supplied, str) or len(supplied)!=64 or not supplied.isascii() or not hmac.compare_digest(supplied, signature(payload, key)):
        raise ValueError('Detection asset signature is invalid.')
    return context


def attribute(connection, detection_id, context, node, configured):
    if context is None: return
    from backend.agent.service import bind
    bind(connection, context['asset_id'], [detection_id], 'trusted-ingestion:' + node, configured)
