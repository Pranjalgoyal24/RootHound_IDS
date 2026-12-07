"""Shared pytest fixtures for RootHound IDS 2.0."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import create_app  # noqa: E402
from database.db import DatabaseManager  # noqa: E402


@pytest.fixture
def temp_db(tmp_path: Path) -> DatabaseManager:
    return DatabaseManager(tmp_path / "test_roothound.db")


@pytest.fixture
def client(tmp_path: Path):
    db_path = tmp_path / "test_web.db"
    application = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_path,
        }
    )
    with application.test_client() as test_client:
        yield test_client
