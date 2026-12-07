"""Compatibility entry point so `python web/app.py` launches RootHound IDS 2.0."""

from __future__ import annotations

import os
import sys

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from app import create_app  # noqa: E402

app = create_app()

if __name__ == "__main__":  # pragma: no cover
    app.run(
        host=app.config["HOST"],
        port=app.config["PORT"],
        debug=False,
    )
