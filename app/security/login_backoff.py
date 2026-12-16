from threading import Lock
from time import monotonic

RESET_AFTER = 15 * 60
MAX_DELAY = 60

# Email -> (failure count, cooldown deadline, last failure time)
_attempts: dict[str, tuple[int, float, float]] = {}
_lock = Lock()


def is_cooling_down(email: str) -> bool:
    with _lock:
        attempt = _attempts.get(email)
        return attempt is not None and monotonic() < attempt[1]


def record_failure(email: str) -> None:
    with _lock:
        now = monotonic()
        expired = [
            key for key, (_, _, last_failure) in _attempts.items()
            if now - last_failure >= RESET_AFTER
        ]
        for key in expired:
            del _attempts[key]

        failures, deadline, _ = _attempts.get(email, (0, 0.0, 0.0))
        if now < deadline:
            return

        failures = min(failures + 1, 7)
        delay = min(5 * 2 ** (failures - 3), MAX_DELAY) if failures >= 3 else 0
        _attempts[email] = (failures, now + delay, now)


def clear_failures(email: str) -> None:
    with _lock:
        _attempts.pop(email, None)