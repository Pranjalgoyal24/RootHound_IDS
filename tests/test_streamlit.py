"""Headless Streamlit AppTest validation for streamlit_app.py."""

from __future__ import annotations

from pathlib import Path

from streamlit.testing.v1 import AppTest

import config


def test_streamlit_app_renders_and_loads_simulation(tmp_path: Path, monkeypatch) -> None:
    """Verify streamlit_app.py renders without exception and executes Safe Simulation."""
    monkeypatch.setattr(config.Config, "DATABASE_PATH", tmp_path / "st_test.db")

    at = AppTest.from_file(
        str(Path(__file__).resolve().parent.parent / "streamlit_app.py"),
        default_timeout=15,
    )
    at.run()
    assert not at.exception

    # Click 'Load safe test scenario' in sidebar (second button)
    sim_buttons = [b for b in at.sidebar.button if "Load safe test scenario" in b.label]
    assert len(sim_buttons) == 1
    sim_buttons[0].click().run()
    assert not at.exception

    # Verify KPI metrics updated from SQLite (Events stored == 8, Active alerts == 1)
    metric_values = {m.label: m.value for m in at.metric}
    assert metric_values["Events stored"] == "8"
    assert metric_values["Failed logons (4625)"] == "8"
    assert metric_values["Active alerts"] == "1"
