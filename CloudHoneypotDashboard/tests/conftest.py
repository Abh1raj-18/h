import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend import database  # noqa: E402


@pytest.fixture
def conn(tmp_path):
    connection = database.connect(tmp_path / "test.db")
    yield connection
    connection.close()
