import hashlib
import json
import logging
import os
import socket
import ssl
import traceback
import uuid
from contextvars import ContextVar
from pathlib import Path
from urllib.error import HTTPError, URLError

import azure.functions as func

LOGGER = logging.getLogger("functions.account_manager")
REQUEST_ID = ContextVar("identity_request_id", default="-")

def log_event(level, event, **fields):
    """Structured logs with only explicitly chosen, nonsensitive fields."""
    payload = {"event": event, "requestId": REQUEST_ID.get(), **fields}
    LOGGER.log(level, "IDENTITY_ACCOUNT_MANAGER %s", json.dumps(payload, separators=(",", ":"), default=str))


def code_version():
    """Fingerprint the account-manager endpoint source for its codeVersion field."""
    try:
        with open(Path(__file__).resolve().parents[1] / "functions" / "account_manager.py", "rb") as source_file:
            return hashlib.sha256(source_file.read()).hexdigest()[:16]
    except OSError:
        log_event(logging.WARNING, "source_fingerprint_unavailable")
        return "unavailable"


def debug_enabled():
    """Detailed client-facing exception metadata only in explicit local development."""
    return (
        os.environ.get("AZURE_FUNCTIONS_ENVIRONMENT", "").lower() == "development"
        and os.environ.get("IDENTITY_DEBUG_ERRORS", "").lower() in ("true", "1")
    )


def json_response(body, status=200, extra_headers=None):
    return func.HttpResponse(
        json.dumps(body), status_code=status, mimetype="application/json",
        headers=extra_headers,
    )


def safe_exception_details(exc):
    """No exception messages, URLs, source lines, tokens, or local variables."""
    details = {"exceptionType": type(exc).__name__}
    if isinstance(exc, HTTPError):
        details["upstreamHttpStatus"] = exc.code
    if isinstance(exc, (TimeoutError, socket.timeout)):
        details["category"] = "timeout"
    elif isinstance(exc, socket.gaierror):
        details["category"] = "dns"
        details["dnsErrorCode"] = exc.errno
    elif isinstance(exc, ssl.SSLError):
        details["category"] = "tls"
    elif isinstance(exc, URLError):
        details["category"] = "network"
        reason = getattr(exc, "reason", None)
        details["networkReasonType"] = type(reason).__name__
        if isinstance(reason, OSError):
            details["osErrorCode"] = reason.errno
    elif isinstance(exc, OSError):
        details["category"] = "os"
        details["osErrorCode"] = exc.errno
    else:
        details["category"] = "application_or_sdk"
        for attribute in ("status_code", "error_code"):
            value = getattr(exc, attribute, None)
            if isinstance(value, (str, int)) and len(str(value)) < 80:
                details[attribute] = value
    details["trace"] = [
        {"file": os.path.basename(frame.filename), "function": frame.name, "line": frame.lineno}
        for frame in traceback.extract_tb(exc.__traceback__)[-6:]
    ]
    return details


def failure(message, status, stage, exc=None, *, partial_success=False,
            upstream_status=None, upstream_content_type=None):
    """Uniform JSON errors; logs correlate with response diagnosticId."""
    diagnostic_id = uuid.uuid4().hex
    data = {
        "success": False,
        "error": message,
        "stage": stage,
        "diagnosticId": diagnostic_id,
        "codeVersion": code_version(),
        "partialSuccess": partial_success,
    }
    if upstream_status is not None:
        data["upstreamStatus"] = upstream_status
    if debug_enabled():
        if upstream_content_type:
            data["upstreamContentType"] = upstream_content_type.split(";", 1)[0]
        if exc is not None:
            data["debug"] = safe_exception_details(exc)
    log_fields = {
        "diagnosticId": diagnostic_id,
        "stage": stage,
        "status": status,
        "upstreamStatus": upstream_status,
        "partialSuccess": partial_success,
        "exceptionType": type(exc).__name__ if exc else None,
    }
    if exc is not None:
        log_fields["exceptionTrace"] = safe_exception_details(exc).get("trace", [])
    log_event(logging.ERROR, "request_failed", **log_fields)
    return json_response(data, status)
