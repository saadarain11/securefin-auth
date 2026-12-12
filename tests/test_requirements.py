"""DEF-008: every runtime package, direct or indirect, is pinned to an exact version."""

from importlib.metadata import distribution
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

REQUIREMENTS = Path(__file__).resolve().parent.parent / "requirements.txt"
RUNTIME_ROOTS = [
    "Flask", "Flask-SQLAlchemy", "Flask-WTF", "Flask-Limiter", "argon2-cffi",
    "cryptography", "python-dotenv", "email-validator",
]


def _pins() -> dict[str, str]:
    pins = {}
    for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            name, sep, version = line.partition("==")
            assert sep and version, f"not pinned exactly: {line}"
            pins[canonicalize_name(name)] = version
    return pins


def _runtime_closure() -> set[str]:
    seen: set[str] = set()
    stack = list(RUNTIME_ROOTS)
    while stack:
        name = canonicalize_name(stack.pop())
        if name in seen:
            continue
        seen.add(name)
        for raw in distribution(name).requires or []:
            req = Requirement(raw)
            if req.marker is None or req.marker.evaluate({"extra": ""}):
                stack.append(req.name)
    return seen


def test_every_line_is_an_exact_pin():
    assert _pins()


def test_every_runtime_dependency_is_pinned_to_the_installed_version():
    pins = _pins()
    missing = sorted(_runtime_closure() - set(pins))
    assert missing == [], f"add these to requirements.txt: {missing}"
    for name in _runtime_closure():
        assert pins[name] == distribution(name).version, name
