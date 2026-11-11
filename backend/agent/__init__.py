"""Optional agent registration; disabled imports never load agent dependencies."""
import os
from flask import jsonify

def register_agent(app):
    enabled=os.getenv('AGENT_ENABLED')=='1' or app.config.get('AGENT_ENABLED') is True
    if not enabled:
        @app.get('/api/agent/status')
        def agent_disabled():
            return jsonify(data={'enabled':False,'authentication_configured':False,'automatic_investigation':False},meta={})
        return
    from backend.agent.routes import register
    register(app)
