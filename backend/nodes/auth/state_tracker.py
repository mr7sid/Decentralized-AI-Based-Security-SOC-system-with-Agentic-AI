from collections import defaultdict
from contextlib import contextmanager
from threading import Lock


class AuthStateTracker:
    """In-memory authentication counters grouped by source IP."""

    def __init__(self):
        self._lock = Lock()
        self._state = defaultdict(
            lambda: {
                "failed_login_count": 0,
                "successful_login_count": 0,
                "usernames": set(),
            }
        )

    def record_event(self, source_ip, username, login_successful):
        """Immediately count one event, preserving the original public API."""
        with self.pending_event(source_ip, username, login_successful) as state:
            return state

    @contextmanager
    def pending_event(self, source_ip, username, login_successful):
        """Include this event in features; retain it only if processing succeeds.

        The lock covers staging, processing, and commit so concurrent requests
        cannot overwrite each other's counts. No event identity is inferred.
        """
        with self._lock:
            previous = self._state.get(source_ip, {
                "failed_login_count": 0,
                "successful_login_count": 0,
                "usernames": set(),
            })
            candidate = {
                "failed_login_count": previous["failed_login_count"],
                "successful_login_count": previous["successful_login_count"],
                "usernames": previous["usernames"].copy(),
            }
            candidate["usernames"].add(username)
            if login_successful:
                candidate["successful_login_count"] += 1
            else:
                candidate["failed_login_count"] += 1

            yield {
                "failed_login_count": candidate["failed_login_count"],
                "successful_login_count": candidate["successful_login_count"],
                "number_of_users_targeted": len(candidate["usernames"]),
            }
            self._state[source_ip] = candidate
