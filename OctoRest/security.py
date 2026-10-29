from collections import OrderedDict, deque
from math import ceil
from time import monotonic
from urllib.parse import urlsplit


AUTH_RATE_LIMITS = {
    "/auth/login": (10, 300),
    "/auth/register": (5, 3600),
}


def normalize_octoprint_url(value: str) -> str:
    """Accept only OctoPrint's fixed local HTTP origin."""
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
    except ValueError as error:
        raise ValueError("Use the OctoPrint address http://octopi.local.") from error
    if (
        parsed.scheme != "http"
        or not parsed.hostname
        or parsed.hostname.casefold() != "octopi.local"
        or port not in (None, 80)
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("Use the OctoPrint address http://octopi.local.")
    return "http://octopi.local"


class SlidingWindowRateLimiter:
    def __init__(
        self,
        limits: dict[str, tuple[int, int]],
        max_clients: int = 4096,
    ) -> None:
        self._limits = limits
        self._max_clients = max_clients
        self._attempts: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()

    def check(
        self,
        client: str,
        path: str,
        now: float | None = None,
    ) -> int:
        limit, window_seconds = self._limits[path]
        current_time = monotonic() if now is None else now
        key = (client, path)
        attempts = self._attempts.get(key)
        if attempts is None:
            if len(self._attempts) >= self._max_clients:
                self._attempts.popitem(last=False)
            attempts = deque()
            self._attempts[key] = attempts
        else:
            self._attempts.move_to_end(key)

        while attempts and current_time - attempts[0] >= window_seconds:
            attempts.popleft()

        if len(attempts) >= limit:
            return max(1, ceil(window_seconds - (current_time - attempts[0])))

        attempts.append(current_time)
        return 0
