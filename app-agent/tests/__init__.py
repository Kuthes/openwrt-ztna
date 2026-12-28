"""Offline unit and loopback integration tests for app-agent."""

from pathlib import Path
import sys

APP_AGENT_ROOT = str(Path(__file__).resolve().parent.parent)
if APP_AGENT_ROOT not in sys.path:
    sys.path.insert(0, APP_AGENT_ROOT)
