"""Build provenance, version-specific deployment receipt, and footer formatting."""

import json
import re
import subprocess
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

BASE_DIR = Path(__file__).resolve().parent.parent
DEPLOYMENT_DIR = Path("/home/data")


def read_json(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, UnicodeError, ValueError):
        return {}


def central_time(value):
    if not value:
        return "Not recorded"
    try:
        timestamp = datetime.fromisoformat(value) if isinstance(value, str) else value
        if timestamp.tzinfo is None:
            return "Not recorded"
        return timestamp.astimezone(ZoneInfo("America/Chicago")).strftime(
            "%m/%d/%Y %I:%M:%S %p %Z"
        )
    except (ValueError, TypeError, AttributeError):
        return "Not recorded"


def load_build_metadata():
    metadata = read_json(BASE_DIR / "build_metadata.json")
    if not metadata and (BASE_DIR / ".git").exists():
        try:
            commit = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=BASE_DIR,
                text=True, stderr=subprocess.DEVNULL, timeout=2,
            ).strip()
            return {"commit": commit}
        except (OSError, subprocess.SubprocessError):
            pass
    return metadata


def footer_metadata(metadata, started_at):
    commit = metadata.get("commit", "")
    code = commit[:12] if isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40,64}", commit) else "Local"
    build_url = metadata.get("build_url", "")
    if not isinstance(build_url, str) or not build_url.startswith("https://"):
        build_url = None
    else:
        try:
            if not urlsplit(build_url).netloc:
                build_url = None
        except ValueError:
            build_url = None
    deployment = {}
    deployment_key = metadata.get("deployment_key", "")
    if isinstance(deployment_key, str) and re.fullmatch(r"[0-9a-f]{32}", deployment_key):
        receipt = read_json(DEPLOYMENT_DIR / f"identity-deployment-{deployment_key}.json")
        if all(receipt.get(key) == metadata.get(key) for key in ("commit", "build_id", "deployment_key")):
            deployment = receipt
    return {
        "code": code,
        "build": metadata.get("build_number") or "Local",
        "build_url": build_url,
        "deployed": central_time(deployment.get("deployed_at")),
        "started": central_time(started_at),
    }
