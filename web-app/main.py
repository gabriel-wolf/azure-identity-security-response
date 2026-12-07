"""ASGI entrypoint preserving compatibility with `uvicorn main:app`."""

from app.main import app

__all__ = ["app"]
