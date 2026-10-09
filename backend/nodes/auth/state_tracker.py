from collections import defaultdict


class AuthStateTracker:
    """In-memory authentication counters grouped by source IP."""

    def __init__(self):
        self._state = defaultdict(
            lambda: {
                "failed_login_count": 0,
                "successful_login_count": 0,
                "usernames": set(),
            }
        )

    def record_event(self, source_ip, username, login_successful):
        state = self._state[source_ip]
        state["usernames"].add(username)

        if login_successful:
            state["successful_login_count"] += 1
        else:
            state["failed_login_count"] += 1

        return {
            "failed_login_count": state["failed_login_count"],
            "successful_login_count": state["successful_login_count"],
            "number_of_users_targeted": len(state["usernames"]),
        }
