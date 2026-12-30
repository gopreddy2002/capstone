"""Vercel serverless entrypoint for WebGuard FastAPI app."""
import sys
from pathlib import Path

WEBGUARD_DIR = Path(__file__).resolve().parent.parent / "webguard"
if str(WEBGUARD_DIR) not in sys.path:
    sys.path.insert(0, str(WEBGUARD_DIR))

from app import app  # noqa: E402,F401
