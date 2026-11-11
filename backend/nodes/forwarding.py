"""Fixed loopback central address; optional port for isolated service testing."""
import os


def central_endpoint():
    port = int(os.getenv('SOC_CENTRAL_PORT', '5000'))
    if not 1024 <= port <= 65535: raise ValueError('Invalid SOC central port.')
    return f'http://127.0.0.1:{port}/api/detections'


def delivery_details(response, detection):
    result = {'sent':True, 'status_code':response.status_code}
    if 'asset_context' in detection:
        try: body = response.json()
        except ValueError: return {'sent':False,'error':'Central SOC returned invalid JSON.'}
        if not isinstance(body,dict) or not isinstance(body.get('detection'),dict):
            return {'sent':False,'error':'Central SOC returned incomplete ingestion details.'}
        result['result'] = body
    return result
