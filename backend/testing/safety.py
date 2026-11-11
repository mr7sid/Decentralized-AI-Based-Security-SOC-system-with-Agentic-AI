"""Exact clone identity and exclusive temporary-schema guards."""
import os
import re
from sqlalchemy.engine import make_url
from backend.agent.storage import CLONE,guard_url


def clone_target(value):
    url = make_url(value)
    guard_url(url)
    if (url.get_backend_name() != 'postgresql' or url.host != '127.0.0.1'
            or url.port != 5432 or url.database != CLONE):
        raise RuntimeError('Only the approved local test clone is authorized.')
    return url


def test_target(value):
    url = make_url(value)
    temporary = (url.host == '127.0.0.1' and url.port != 5432
                 and url.database and url.database.startswith('soc_phase5_test_'))
    if temporary: return url
    if os.getenv('SOC_TEST_CLONE_SCHEMAS') == '1': return clone_target(value)
    raise RuntimeError('An explicitly isolated test runner target is required.')


def private_test_schema(value):
    return bool(re.fullmatch(r'(?:soc_test_|agent_empty_|soc_demo_)[a-f0-9]{32}', value or ''))
