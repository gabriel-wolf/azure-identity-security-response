"""Non-secret settings shared by the two HTTP functions."""
import json
import re
from pathlib import Path


def load_config(path=None):
    path = path or Path(__file__).parent / "config" / "azure.json"
    config = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    routes = config["routes"]
    if set(routes) != {"accountManager", "vipLogic"}:
        raise ValueError("Configure exactly accountManager and vipLogic routes")
    if any(not isinstance(route, str) or not re.fullmatch(
        r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", route
    ) for route in routes.values()):
        raise ValueError("Routes must be literal relative paths")
    if len({route.lower() for route in routes.values()}) != 2:
        raise ValueError("Routes must be distinct")
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]", config["keyVaultName"]):
        raise ValueError("Configure a valid keyVaultName")
    if not isinstance(config["defaultServiceNowTarget"], str) or not config["defaultServiceNowTarget"]:
        raise ValueError("Configure a defaultServiceNowTarget")
    return config


CONFIG = load_config()
