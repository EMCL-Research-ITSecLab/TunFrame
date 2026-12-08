"""Shared fixtures: every test starts from clean phase events and no active run report."""
import logging

import pytest

import main  # module-level code only; main.main() is never called
from detection import evaluate as ev


def _reset_phase_events():
    for event in (ev.wartime_stop_event, ev.peacetime_stop_event, ev.peacetime_done):
        event.clear()
    ev.reset_wartime_stop()
    ev.clear_window_finish()


@pytest.fixture(autouse=True)
def clean_run_state(monkeypatch):
    """Run from the project root, quiet, with no run report and cleared phase events."""
    monkeypatch.chdir(main.PROJECT_ROOT)
    monkeypatch.setattr(main, 'REPORT', None)
    level = main.logger.level
    main.logger.setLevel(logging.ERROR)
    _reset_phase_events()
    yield
    main.close_run_report()
    main.logger.setLevel(level)
    _reset_phase_events()


@pytest.fixture
def results_dir(tmp_path, monkeypatch):
    """Point main.RESULTS_DIR at a temporary directory."""
    monkeypatch.setattr(main, 'RESULTS_DIR', tmp_path)
    return tmp_path
