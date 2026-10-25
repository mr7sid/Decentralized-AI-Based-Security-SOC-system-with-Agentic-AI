"""HTTP deployment contract regressions; no configured database is contacted."""

import unittest
from test_idempotency import load_backend


class ServiceConfigurationTests(unittest.TestCase):
    def test_central_readiness_is_registered_separately_from_health(self):
        backend = load_backend()
        routes = {rule.rule for rule in backend.app.url_map.iter_rules()}
        self.assertIn("/health", routes)
        self.assertIn("/ready", routes)


if __name__ == "__main__":
    unittest.main()
