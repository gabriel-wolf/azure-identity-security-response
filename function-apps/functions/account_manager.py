import logging
import time
import uuid
from datetime import datetime, timezone
from urllib.error import URLError

import azure.functions as func

from configuration import CONFIG
from services.identity import (
    MAX_RESPONSE_BYTES, account_request, get_secret, secrets_client,
    parsed_body, upstream_response, outbound_ip_diagnostic,
)
from services.servicenow import SERVICENOW_URLS, create_order
from services.entra import _lookup_graph_user
from shared.identity_validation import canonical_username
from shared.telemetry import (
    REQUEST_ID, code_version, failure, json_response, log_event, safe_exception_details,
)

bp = func.Blueprint()
VALID_ACTIONS = {"Disable", "DisableReset", "Enable"}


def validate_request(body):
    if not isinstance(body, dict):
        raise ValueError("JSON object required")
    username = body.get("username")
    if not isinstance(username, str) or not username.strip() or len(username) > 256:
        raise ValueError("Missing or invalid username")
    if username != username.strip() or "/" in username or "\\" in username:
        raise ValueError("Invalid username")
    method = body.get("method")
    if not isinstance(method, str) or method.upper() not in {"GET", "PATCH"}:
        raise ValueError("Invalid method. Supported methods are GET and PATCH.")
    method = method.upper()
    action = body.get("action")
    if method == "PATCH" and (not isinstance(action, str) or action not in VALID_ACTIONS):
        raise ValueError("Invalid action. Supported actions are Disable, DisableReset, and Enable.")
    if method == "PATCH" and action in {"Disable", "DisableReset"}:
        target = body.get("serviceNowTarget", CONFIG.get("defaultServiceNowTarget"))
        if not isinstance(target, str) or target.lower() not in SERVICENOW_URLS:
            raise ValueError("Invalid ServiceNow Target. Supported targets are production and test.")
        for field in ("description", "reference"):
            if not isinstance(body.get(field, ""), str):
                raise ValueError(f"Invalid {field}")
    return username, method, action


def handle_request(req, *, vip_only=False):
    stage = "parse_request"
    try:
        log_event(logging.INFO, "request_processing_start", vipOnly=vip_only)
        try:
            body = req.get_json()
        except ValueError as exc:
            return failure("Invalid or missing JSON payload", 400, stage, exc)

        if isinstance(body, dict):
            if vip_only and "target" in body:
                return failure("Zscaler requests must not include target", 400, "validate_request")
            if "test" in body:
                if set(body) != {"test"} or body["test"] is not True:
                    return failure("Send only test: true for a connectivity check", 400, "validate_request")
                log_event(logging.INFO, "connectivity_test_start")
                return json_response({
                    "success": True,
                    "message": "IDENTITY-FA-AccountManager is reachable",
                    "codeVersion": code_version(),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    **outbound_ip_diagnostic(),
                })
            if set(body) == {"probe"} and body["probe"] is True:
                log_event(logging.INFO, "probe_success")
                return json_response({"probe": True})
            if "probe" in body:
                return failure("Send only probe: true for a probe", 400, "validate_request")

        stage = "validate_request"
        try:
            username, method, action = validate_request(body)
        except ValueError as exc:
            return failure(str(exc), 400, stage, exc)
        # Log only selected identity fields during identity validation.
        log_event(logging.INFO, "request_validated", method=method,
                  action=action if method == "PATCH" else None)

        patch_completed = False
        stage = "key_vault_client"
        client = secrets_client()
        stage = "key_vault_identity_secret"
        identity_token = get_secret(client, "Identity")

        sn_target = None
        sn_password = None
        if method == "PATCH" and action in {"Disable", "DisableReset"}:
            sn_target = body.get("serviceNowTarget", CONFIG.get("defaultServiceNowTarget")).lower()
            stage = "key_vault_servicenow_secret"
            sn_password = get_secret(client, "ServiceNow")
            log_event(logging.INFO, "servicenow_target_selected", target=sn_target)

        stage = "identity_get"
        get_status, get_raw, get_type = account_request("GET", username, identity_token)
        if len(get_raw) > MAX_RESPONSE_BYTES:
            return failure("Identity response too large", 502, stage)
        if not 200 <= get_status < 300:
            log_event(logging.WARNING, "identity_validation", originalInput=username,
                      resolvedIdentityUsername=None, resolvedEntraUsername=None,
                      identityValidationResult="identity_lookup_failed")
            return failure("Identity GET returned an error", get_status, stage,
                           upstream_status=get_status, upstream_content_type=get_type)
        stage = "identity_validation"
        try:
            resolved_username = canonical_username(parsed_body(get_raw), username)
        except ValueError as exc:
            return failure(str(exc), 502, stage)
        status, user, problem = _lookup_graph_user(resolved_username, original_input=username)
        if problem:
            return failure(problem, status, stage, upstream_status=status)
        username = resolved_username
        if method == "GET":
            log_event(logging.INFO, "account_lookup_success", upstreamStatus=get_status)
            return upstream_response(get_status, get_raw, get_type)

        stage = "identity_patch"
        log_event(logging.WARNING, "account_mutation_start", action=action)
        patch_status, patch_raw, patch_type = account_request("PATCH", username, identity_token, action)
        if len(patch_raw) > MAX_RESPONSE_BYTES:
            return failure("Identity PATCH response too large; outcome requires verification",
                           502, stage, partial_success=False)
        if patch_status != 200:
            # Deliberately do not log the raw PATCH error body: it may contain PII or secrets.
            log_event(logging.ERROR, "identity_patch_rejected", upstreamStatus=patch_status,
                      responseBytes=len(patch_raw), action=action)
            return failure(
                "Identity PATCH returned an unexpected status; outcome requires verification",
                patch_status, stage, partial_success=200 <= patch_status < 300,
                upstream_status=patch_status, upstream_content_type=patch_type,
            )
        if action == "Enable":
            log_event(logging.INFO, "account_mutation_success", action=action)
            return upstream_response(patch_status, patch_raw, patch_type)
        patch_completed = True
        log_event(logging.INFO, "identity_patch_succeeded", action=action)

        stage = "servicenow_order"
        log_event(logging.INFO, "servicenow_order_start", target=sn_target)
        sn_status, sn_raw, sn_type = create_order(username, body, sn_target, sn_password)
        if len(sn_raw) > MAX_RESPONSE_BYTES:
            return failure("ServiceNow response too large; order outcome requires verification",
                           502, stage, partial_success=True)
        if not 200 <= sn_status < 300:
            return failure("Identity update succeeded, but ServiceNow order failed",
                           502, stage, partial_success=True, upstream_status=sn_status,
                           upstream_content_type=sn_type)
        log_event(logging.INFO, "servicenow_order_succeeded", target=sn_target,
                  upstreamStatus=sn_status)
        return json_response({"Identity": parsed_body(patch_raw),
                              "serviceNow": parsed_body(sn_raw)}, 200)

    except (URLError, TimeoutError, OSError) as exc:
        return failure(
            "Upstream connection failed" +
            ("; operation outcome requires verification" if stage in ("identity_patch", "servicenow_order") else ""),
            502, stage, exc, partial_success=locals().get("patch_completed", False),
        )
    except Exception as exc:
        return failure(
            "Internal integration error" +
            ("; operation outcome requires verification" if stage in ("identity_patch", "servicenow_order") else ""),
            502, stage, exc, partial_success=locals().get("patch_completed", False),
        )


def invoke_with_logging(req, *, vip_only=False):
    request_id = uuid.uuid4().hex[:12]
    ctx_token = REQUEST_ID.set(request_id)
    start = time.monotonic()
    try:
        log_event(logging.INFO, "invocation_start", codeVersion=code_version(), vipOnly=vip_only)
        result = handle_request(req, vip_only=vip_only)
        log_event(
            logging.INFO if result.status_code < 400 else logging.WARNING,
            "invocation_complete", status=result.status_code,
            elapsedMs=round((time.monotonic() - start) * 1000, 1),
        )
        return result
    except Exception as exc:
        # Do not log exc_info or str(exc): Azure SDK errors may embed sensitive URLs.
        log_event(logging.ERROR, "invocation_unhandled_exception",
                  exceptionType=type(exc).__name__,
                  exceptionTrace=safe_exception_details(exc).get("trace", []))
        raise
    finally:
        REQUEST_ID.reset(ctx_token)


@bp.function_name(name="user_account_manager")
@bp.route(route=CONFIG["routes"]["accountManager"], methods=["POST"],
          auth_level=func.AuthLevel.FUNCTION)
def user_account_manager(req: func.HttpRequest) -> func.HttpResponse:
    return invoke_with_logging(req)
