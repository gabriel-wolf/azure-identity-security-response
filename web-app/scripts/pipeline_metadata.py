"""Package CI build provenance alongside the application for one ZIP deployment."""

import argparse
import json
import os
import subprocess
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def package(output):
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if commit != os.environ["BUILD_SOURCEVERSION"]:
        raise ValueError("Checkout does not match the pipeline source version")
    metadata = {
        "commit": commit,
        "build_id": os.environ["BUILD_BUILDID"],
        "build_number": os.environ["BUILD_BUILDNUMBER"],
        "build_url": (
            os.environ["SYSTEM_COLLECTIONURI"].rstrip("/") + "/"
            + quote(os.environ["SYSTEM_TEAMPROJECT"], safe="")
            + "/_build/results?buildId=" + quote(os.environ["BUILD_BUILDID"], safe="")
        ),
        "built_at": utc_now(),
        "deployment_key": uuid.uuid4().hex,
    }
    subprocess.run(["git", "archive", "--format=zip", f"--output={output}", "HEAD"], check=True)
    with zipfile.ZipFile(output, "a", zipfile.ZIP_DEFLATED) as archive:
        required = {"main.py", "app/main.py", "requirements.txt", ".deployment"}
        if not required.issubset(archive.namelist()):
            raise ValueError("ZIP must contain main.py, app/main.py, requirements.txt and .deployment at its root")
        requirements = archive.read("requirements.txt").decode("utf-8")
        if not any(line.strip().split("[")[0].split("==")[0] == "uvicorn"
                   for line in requirements.splitlines()):
            raise ValueError("Packaged requirements.txt must include uvicorn")
        if "SCM_DO_BUILD_DURING_DEPLOYMENT=true" not in archive.read(".deployment").decode("utf-8"):
            raise ValueError("Packaged .deployment must enable Oryx remote build")
        if "build_metadata.json" in archive.namelist():
            raise ValueError("Build metadata must be generated, never committed")
        archive.writestr("build_metadata.json", json.dumps(metadata))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("package",))
    parser.add_argument("package_path", type=Path)
    args = parser.parse_args()
    package(args.package_path)
