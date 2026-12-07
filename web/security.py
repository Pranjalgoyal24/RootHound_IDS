"""Security helpers (CSRF protection and HTTP security headers)."""

from __future__ import annotations

import hmac
import secrets
from functools import wraps
from typing import Callable

from flask import Response, abort, current_app, request, session


def get_csrf_token() -> str:
    """Return or initialize a per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def verify_csrf_token() -> bool:
    """Validate CSRF token from form field or X-CSRFToken header."""
    if current_app.config.get("DISABLE_CSRF_FOR_TESTS"):
        return True
    expected = session.get("_csrf_token")
    if not expected:
        return False
    provided = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRFToken")
        or ""
    )
    if not provided:
        return False
    return hmac.compare_digest(str(expected), str(provided))


def csrf_protected(view_fn: Callable) -> Callable:
    """Decorator enforcing CSRF validation on state-changing endpoints."""

    @wraps(view_fn)
    def wrapped(*args, **kwargs):
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if not verify_csrf_token():
                abort(403, description="CSRF token missing or invalid.")
        return view_fn(*args, **kwargs)

    return wrapped


def apply_security_headers(response: Response) -> Response:
    """Attach defensive HTTP headers to every response."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';",
    )
    return response
