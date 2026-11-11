from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = REPO_ROOT / "examples" / "go"


@pytest.fixture(scope="session")
def examples() -> Path:
    return EXAMPLES
