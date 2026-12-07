"""Centralized configuration for RootHound IDS 2.0."""

from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
LOGS_DIR = BASE_DIR / "logs"
REPORTS_DIR = BASE_DIR / "reports"
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"


def ensure_runtime_directories() -> None:
    """Create local runtime directories if they do not exist."""
    for directory in (DATA_DIR, LOGS_DIR, REPORTS_DIR):
        directory.mkdir(parents=True, exist_ok=True)


def _get_or_create_secret_key() -> str:
    """Return a secret key from env or ephemeral CSPRNG without hardcoding secrets."""
    env_key = os.environ.get("ROOTHOUND_SECRET_KEY", "").strip()
    if env_key:
        return env_key
    return secrets.token_hex(32)


class Config:
    """Default production-safe local configuration."""

    APP_NAME = "RootHound IDS 2.0"
    APP_VERSION = "2.0.0"

    HOST = os.environ.get("ROOTHOUND_HOST", "127.0.0.1")
    PORT = int(os.environ.get("ROOTHOUND_PORT", "5000"))
    DEBUG = False
    TESTING = False

    SECRET_KEY = _get_or_create_secret_key()
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False  # Local HTTP localhost binding by default

    DATABASE_PATH = Path(
        os.environ.get("ROOTHOUND_DB_PATH", str(DATA_DIR / "roothound.db"))
    )
    LOG_FILE = LOGS_DIR / "roothound.log"

    # Windows Event Log collection settings
    EVENT_LOG_SERVER = "localhost"
    EVENT_LOG_TYPE = "Security"
    EVENT_LOG_LIMIT = int(os.environ.get("ROOTHOUND_EVENT_LIMIT", "200"))
    EVENT_LOG_LOOKBACK_HOURS = int(os.environ.get("ROOTHOUND_LOOKBACK_HOURS", "24"))

    # Brute-force detection defaults
    BRUTE_FORCE_THRESHOLD = int(os.environ.get("ROOTHOUND_BF_THRESHOLD", "5"))
    BRUTE_FORCE_WINDOW_MINUTES = int(os.environ.get("ROOTHOUND_BF_WINDOW_MIN", "5"))

    # Timeline & UI defaults
    TIMELINE_LIMIT = 100
    PROCESS_SCAN_LIMIT = 500


class TestingConfig(Config):
    """Isolated configuration for automated unit and integration tests."""

    TESTING = True
    DEBUG = False
    SECRET_KEY = secrets.token_hex(32)


def configure_logging(log_file: Path | None = None) -> logging.Logger:
    """Configure application logging without exposing sensitive data."""
    ensure_runtime_directories()
    target_log = log_file or Config.LOG_FILE

    logger = logging.getLogger("roothound")
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = logging.FileHandler(target_log, encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    return logger
