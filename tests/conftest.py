from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = REPO_ROOT / "examples" / "go"


@pytest.fixture(scope="session")
def examples() -> Path:
    return EXAMPLES


def api_client(app, **kwargs):
    """A test client that calls the API the way the dashboard does: on loopback, with the request header
    that state-changing calls need. Tests of those protections build their own TestClient."""
    from fastapi.testclient import TestClient
    from kyberlift.api.auth import CSRF_HEADER

    headers = {CSRF_HEADER: "1", **kwargs.pop("headers", {})}
    return TestClient(app, base_url=kwargs.pop("base_url", "http://127.0.0.1"), headers=headers, **kwargs)
