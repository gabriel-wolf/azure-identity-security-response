import base64
import json
import logging
import time
from functools import lru_cache
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

import azure.functions as func
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient

from configuration import CONFIG
from shared.telemetry import log_event

IDENTITY_BASE = "https://identity.example.invalid/users"
HTTP_TIMEOUT_SECONDS = 30
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


def account_request(method, username, token, action=None):
    url = f"{IDENTITY_BASE}/{quote(username, safe='')}/Account"
    headers = {
        "Accept": "application/json", "Content-Type": "application/json",
        "X-TOKEN": token,
    }
    if method == "GET":
        return call_http("GET", url, headers, destination="identity")
    return call_http(method, url, headers, body={"action": action}, destination="identity")

class NoRedirects(HTTPRedirectHandler):
    """Do not forward credentials on a redirected upstream request."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

OPENER = build_opener(NoRedirects())

def outbound_ip_diagnostic():
    """Public egress IP diagnostic for explicit test requests only."""
    try:
        request = Request(
            "https://api.ipify.org?format=json",
            headers={"Accept": "application/json"},
            method="GET",
        )
        with OPENER.open(request, timeout=5) as result:
            data = json.loads(result.read(1024).decode("utf-8"))
        ip = data.get("ip")
        if not isinstance(ip, str) or not ip:
            raise ValueError("IP service returned no IP")
        return {"outboundIp": ip, "outboundIpSource": "api.ipify.org"}
    except Exception as exc:
        log_event(logging.WARNING, "egress_probe_failed", exceptionType=type(exc).__name__)
        return {"outboundIp": None, "outboundIpError": type(exc).__name__}


def upstream_response(status, raw, content_type):
    """Pass through successful Identity responses without changing their format."""
    return func.HttpResponse(
        body=raw, status_code=status,
        mimetype=content_type.split(";", 1)[0] or "application/json",
        headers={"X-IDENTITY-Response-Source": "Identity"},
    )


def parsed_body(raw):
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        return raw.decode("utf-8", errors="replace")


@lru_cache(maxsize=1)
def secrets_client():
    vault_name = CONFIG["keyVaultName"]
    log_event(logging.INFO, "key_vault_client_initializing")
    client = SecretClient(
        vault_url=f"https://{vault_name}.vault.azure.net/",
        credential=DefaultAzureCredential(),
    )
    log_event(logging.INFO, "key_vault_client_created")
    return client


def get_secret(client, name):
    start = time.monotonic()
    log_event(logging.INFO, "secret_read_start", secretName=name)
    try:
        value = client.get_secret(name).value
        if not isinstance(value, str) or not value:
            raise RuntimeError("Required secret is empty")
        log_event(
            logging.INFO, "secret_read_success", secretName=name,
            elapsedMs=round((time.monotonic() - start) * 1000, 1),
        )
        return value
    except Exception as exc:
        log_event(
            logging.ERROR, "secret_read_failed", secretName=name,
            elapsedMs=round((time.monotonic() - start) * 1000, 1),
            exceptionType=type(exc).__name__,
            exceptionStatus=getattr(exc, "status_code", None),
            exceptionCode=getattr(exc, "error_code", None),
        )
        raise


def call_http(method, url, headers, body=None, basic_auth=None, *, destination="upstream"):
    """Return (status, bytes, content type); never log URL, credentials or body."""
    request_headers = dict(headers)
    if basic_auth is not None:
        user, password = basic_auth
        encoded = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
        request_headers["Authorization"] = "Basic " + encoded
    payload = None if body is None else json.dumps(body).encode("utf-8")
    req = Request(url, headers=request_headers, data=payload, method=method)
    start = time.monotonic()
    log_event(
        logging.INFO, "upstream_request_start", destination=destination,
        method=method, requestBytes=len(payload) if payload is not None else 0,
        timeoutSeconds=HTTP_TIMEOUT_SECONDS,
    )
    try:
        with OPENER.open(req, timeout=HTTP_TIMEOUT_SECONDS) as result:
            raw = result.read(MAX_RESPONSE_BYTES + 1)
            content_type = result.headers.get("Content-Type", "application/json")
            log_event(
                logging.INFO, "upstream_response", destination=destination,
                method=method, status=result.status,
                elapsedMs=round((time.monotonic() - start) * 1000, 1),
                responseBytes=len(raw), contentType=content_type.split(";", 1)[0],
            )
            return result.status, raw, content_type
    except HTTPError as error:
        with error:
            raw = error.read(MAX_RESPONSE_BYTES + 1)
            content_type = error.headers.get("Content-Type", "application/json")
            log_event(
                logging.ERROR, "upstream_http_error", destination=destination,
                method=method, status=error.code,
                elapsedMs=round((time.monotonic() - start) * 1000, 1),
                responseBytes=len(raw), contentType=content_type.split(";", 1)[0],
                # Deliberately no raw response; it may include account data or secrets.
            )
            return error.code, raw, content_type
    except Exception as exc:
        log_event(
            logging.ERROR, "upstream_transport_error", destination=destination,
            method=method, elapsedMs=round((time.monotonic() - start) * 1000, 1),
            exceptionType=type(exc).__name__,
        )
        raise
