"""Runs the real Streamlit app headlessly (no browser) and checks for exceptions."""
import pytest

pytest.importorskip("streamlit.testing.v1")
from streamlit.testing.v1 import AppTest  # noqa: E402

from pathlib import Path  # noqa: E402

from backend import database, test_generator  # noqa: E402

APP = str(Path(__file__).resolve().parent.parent / "app.py")

PAGES = ["Overview", "Activity Timeline", "Source Analysis", "Username Analysis",
         "Command Analysis", "Event Explorer", "Alerts", "Reports"]


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "app.db"))
    monkeypatch.setenv("COWRIE_LOG_PATH", str(tmp_path / "missing.json"))
    return tmp_path


def test_empty_database_shows_empty_state(env):
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    assert any("No events in the database yet" in m.value for m in at.markdown)


def test_all_pages_render_with_data(env):
    conn = database.connect(env / "app.db")
    test_generator.simulate_events(conn, sessions=30, seed=5)
    conn.close()
    at = AppTest.from_file(APP, default_timeout=120).run()
    assert not at.exception
    for page in PAGES:
        at.sidebar.radio[0].set_value(page).run()
        assert not at.exception, f"{page}: {at.exception}"
        assert not at.error, f"{page}: {[e.value for e in at.error]}"
