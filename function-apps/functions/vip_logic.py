"""
VIP account management and protection workflow.

Provides VIP identification, Microsoft Entra user verification,
business-hours protection, Identity account operations, and
security notifications.

HTTP endpoint: POST /api/vip_logic
Authentication: Azure Functions FUNCTION
"""

import hashlib
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import azure.functions as func
from azure.identity import DefaultAzureCredential

from configuration import CONFIG
from functions.account_manager import handle_request
from services.identity import parsed_body
from services.entra import _lookup_graph_user
from services.mail import _mail_credential, _recipients, _mail_html, _send_email, MailFailure, _send_failure_email
from services.servicenow import _create_simulation_ticket, DiagnosticFailure
from shared.identity_validation import canonical_username, validate_identity
from shared.telemetry import log_event

bp = func.Blueprint()
LOG = logging.getLogger(__name__)
VIP_TITLES = tuple(json.loads(os.environ["IDENTITY_VIP_TITLES"]))
if not VIP_TITLES:
    raise ValueError("IDENTITY_VIP_TITLES must not be empty")

def _version():
    try:
        return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:16]
    except OSError:
        return "unavailable"


def _respond(data, status=200, code=None, message=None):
    headers = {}
    if code:
        headers["resultCode"] = code
    if message:
        headers["resultMessage"] = message
    return func.HttpResponse(json.dumps(data), status_code=status,
                             mimetype="application/json", headers=headers)


def _error(message, status, stage, *, partial=False, upstream=None, exc=None):
    diagnostic = uuid.uuid4().hex
    LOG.error("VIP error id=%s stage=%s exception=%s upstream=%s partial=%s",
              diagnostic, stage, type(exc).__name__ if exc else None, upstream, partial)
    body = {"success": False, "error": message, "stage": stage,
            "diagnosticId": diagnostic, "codeVersion": _version(),
            "partialSuccess": partial}
    if upstream is not None:
        body["upstreamStatus"] = upstream
    return _respond(body, status, code="fail", message=message)


def _required_string(data, name):
    v = data.get(name)
    if not isinstance(v, str) or not v.strip():
        raise ValueError(f"{name} must be a nonempty string")
    return v


def _validate(body):
    if not isinstance(body, dict):
        raise ValueError("JSON object required")
    if "target" in body:
        raise ValueError("Zscaler requests must not include target")
    for name in ("force", "emailTeams"):
        if type(body.get(name)) is not bool:
            raise ValueError(f"{name} must be a boolean")
    username = _required_string(body, "username")
    if len(username) > 256 or username != username.strip() or "/" in username or "\\" in username:
        raise ValueError("Invalid username")
    method = _required_string(body, "method")
    if method not in ("GET", "PATCH"):
        raise ValueError("method must be GET or PATCH")
    target = _required_string(body, "serviceNowTarget")
    if target not in ("production", "test"):
        raise ValueError("serviceNowTarget must be production or test")
    if method == "GET" and target != "test":
        raise ValueError("VIP GET simulation requires serviceNowTarget=test")
    for name in ("source", "reason", "description", "reference"):
        _required_string(body, name)
    if "incidentUrl" in body and not isinstance(body["incidentUrl"], str):
        raise ValueError("incidentUrl must be a string")
    if method == "PATCH" and body.get("action") not in ("Disable", "DisableReset", "Enable"):
        raise ValueError("PATCH requires action Disable, DisableReset or Enable")
    # The diagnostic shortcut is handled separately from normal operations.
    return username, method


def _account_call(body):
    # Internal shared handler: does not route through APIM and does not add a new public API.
    request = func.HttpRequest(
        method="POST", url="http://localhost/api/user_account_manager",
        headers={"Content-Type": "application/json"},
        body=json.dumps(body).encode("utf-8"),
    )
    result = handle_request(request)
    raw = result.get_body()
    value = parsed_body(raw)
    return result.status_code, value


def _is_vip(user):
    job = str(user.get("jobTitle") or "").lower()
    return any(title.lower() in job for title in VIP_TITLES)


def _workday_hours(local=None):
    # Logic App rule is 08:00 <= Central time < 20:00, including weekends.
    if local is None:
        local = datetime.now(ZoneInfo("America/Chicago"))
    return 800 <= local.hour * 100 + local.minute < 2000


def _can_proceed(force, vip, during_hours):
    return force or not vip or not during_hours


def _detection_keywords():
    return tuple(term.strip().casefold() for term in
                 os.getenv("VIP_DETECTION_KEYWORDS", "").split(",") if term.strip())


def _detection_details_matches(body, keywords=None):
    if "detectionDetails" not in body:
        return True
    details = body["detectionDetails"]
    if not isinstance(details, str):
        raise ValueError("detectionDetails must be a string")
    if keywords is None:
        keywords = _detection_keywords()
    if not keywords:
        raise RuntimeError("Missing or empty VIP_DETECTION_KEYWORDS")
    return any(term in details.casefold() for term in keywords)


def _diagnostic():
    """Read-only integration checks, plus one email to the default recipient."""
    checks = {}
    context = {}
    run_id = uuid.uuid4().hex

    def check(name, fn, requires=()):
        missing = [r for r in requires if checks[r]["status"] != "pass"]
        if missing:
            checks[name] = {"status": "skip", "requires": missing}
            return
        try:
            details = fn()
            checks[name] = {"status": "pass", **(details or {})}
        except MailFailure as exc:
            checks[name] = {"status": "fail", "upstreamStatus": exc.status,
                            "error": "Graph rejected sendMail"}
            LOG.error("VIP diagnostic %s check=%s Graph status=%s", run_id, name, exc.status)
        except DiagnosticFailure as exc:
            checks[name] = {"status": "fail", "upstreamStatus": exc.status, "error": str(exc)}
            LOG.error("VIP diagnostic %s check=%s status=%s", run_id, name, exc.status)
        except DiagnosticCheckError as exc:
            checks[name] = {"status": "fail", "error": str(exc)}
            LOG.exception("VIP diagnostic %s check=%s", run_id, name)
        except Exception as exc:
            checks[name] = {"status": "fail", "errorType": type(exc).__name__}
            LOG.exception("VIP diagnostic %s check=%s", run_id, name)

    def require(condition, message):
        if not condition:
            raise DiagnosticCheckError(message)

    def setting(name):
        value = os.getenv(name, "").strip()
        require(bool(value), f"Missing {name}")
        return value

    def config_sender():
        setting("VIP_MAIL_SENDER")

    def config_username():
        username = setting("VIP_TEST_USERNAME")
        require(len(username) <= 256 and "/" not in username and chr(92) not in username,
                "Invalid diagnostic username")
        context["username"] = username

    def config_recipient():
        recipient = setting("VIP_DEFAULT_RECIPIENT")
        require(bool(recipient) and "," not in recipient and ";" not in recipient,
                "Diagnostic requires one default recipient")
        context["recipient"] = recipient

    def token():
        credential = DefaultAzureCredential()
        try:
            require(bool(credential.get_token("https://graph.microsoft.com/.default").token),
                    "No Graph token")
        finally:
            credential.close()

    def config_mail_identity():
        client_id = setting("VIP_MAIL_CLIENT_ID")
        try:
            uuid.UUID(client_id)
        except ValueError:
            raise DiagnosticCheckError("VIP_MAIL_CLIENT_ID must be a UUID")

    def mail_token():
        credential = _mail_credential()
        try:
            require(bool(credential.get_token("https://graph.microsoft.com/.default").token),
                    "No mail identity Graph token")
        finally:
            credential.close()
        return {"clientId": os.environ["VIP_MAIL_CLIENT_ID"].strip()}

    def identity():
        status, result = _account_call({"username": context["username"], "method": "GET"})
        if status != 200:
            raise DiagnosticFailure(status, "Identity GET failed")
        context["resolved"] = canonical_username(result, context["username"])
        return {"httpStatus": status}

    def entra():
        status, user, problem = _lookup_graph_user(context["resolved"], original_input=context["username"])
        if problem:
            raise DiagnosticFailure(status, problem)
        context["user"] = user
        return {"httpStatus": status, "isVIP": _is_vip(user)}

    def identity():
        validate_identity(context["username"], context["resolved"], context["user"])

    def vip_rules():
        cases = [(title, True) for title in VIP_TITLES] + [("Security Engineer", False), (None, False)]
        for title, expected in cases:
            require(_is_vip({"jobTitle": title}) == expected, "VIP title mismatch")
        return {"cases": len(cases)}

    def hours():
        tz = ZoneInfo("America/Chicago")
        for hour, minute, expected in [(7,59,False),(8,0,True),(19,59,True),(20,0,False)]:
            for day in (1, 5):  # Tuesday and Saturday, December 2026
                require(_workday_hours(datetime(2026,12,day,hour,minute,tzinfo=tz)) == expected,
                        "Protection window mismatch")
        return {"cases": 8, "centralTime": datetime.now(tz).isoformat(),
                "duringWorkday": _workday_hours()}

    def force_rules():
        for force in (False, True):
            for vip in (False, True):
                for during in (False, True):
                    expected = not (vip and during and not force)
                    require(_can_proceed(force, vip, during) == expected, "Decision mismatch")
        return {"cases": 8}

    def routing():
        default = setting("VIP_DEFAULT_RECIPIENT")
        soc = setting("VIP_SOC_RECIPIENT")
        executive = setting("VIP_EXEC_RECIPIENTS")
        for vip in (False, True):
            for method in ("GET", "PATCH"):
                for teams in (False, True):
                    expected = default if not teams else executive if vip else soc
                    require(bool(expected.strip()) and _recipients(vip, method, teams) == expected,
                            "Recipient routing mismatch")
        return {"cases": 8}

    def config_detection_keywords():
        keywords = _detection_keywords()
        require(bool(keywords), "Missing or empty VIP_DETECTION_KEYWORDS")
        return {"keywordCount": len(keywords)}

    def detection_rules():
        # Fixed fixtures test matching semantics, independently of deployment settings.
        keywords = ("vpn", "proxy", "tor exit node")
        cases = [({}, True), ({"detectionDetails": "VPN infrastructure"}, True),
                 ({"detectionDetails": "suspicious Proxy"}, True),
                 ({"detectionDetails": "TOR EXIT NODE"}, True),
                 ({"detectionDetails": "Suspicious login"}, False),
                 ({"detectionDetails": ""}, False)]
        for payload, expected in cases:
            require(_detection_details_matches(payload, keywords) == expected,
                    "Detection details filter mismatch")
        for value in (None, 123, []):
            try:
                _detection_details_matches({"detectionDetails": value}, keywords)
            except ValueError:
                continue
            raise DiagnosticCheckError("Non-string detectionDetails accepted")
        try:
            _detection_details_matches({"detectionDetails": "VPN"}, ())
        except RuntimeError:
            pass
        else:
            raise DiagnosticCheckError("Empty keyword configuration accepted")
        configured = _detection_keywords()
        require(bool(configured), "Missing or empty VIP_DETECTION_KEYWORDS")
        for term in configured:
            require(_detection_details_matches({"detectionDetails": term.upper()}),
                    "Configured keyword failed to match")
        return {"cases": len(cases) + 4 + len(configured)}

    def render():
        sample = {"displayName": "Diagnostic, VIP", "onPremisesSamAccountName": "diagnostic",
                  "mail": "diagnostic@example.invalid", "jobTitle": "President"}
        context["html"] = _mail_html({"reason": "Integration test <check>", "source": "VIP diagnostic"},
                                     sample, "DIAGNOSTIC ONLY â€” no account changes",
                                     outcome="No account changes or tickets created")
        require("&lt;check&gt;" in context["html"], "HTML escaping failed")

    def send():
        _send_email(context["recipient"], "VIP Function diagnostic", context["html"])
        return {"httpStatus": 202, "deliveryConfirmed": False}

    check("function", lambda: None)
    check("sender_configuration", config_sender)
    check("test_username_configuration", config_username)
    check("default_recipient_configuration", config_recipient)
    check("soc_recipient_configuration", lambda: (setting("VIP_SOC_RECIPIENT") and None))
    check("exec_recipient_configuration", lambda: (setting("VIP_EXEC_RECIPIENTS") and None))
    check("detection_keywords_configuration", config_detection_keywords)
    check("detection_details_filter", detection_rules, ("detection_keywords_configuration",))
    check("graph_token", token)
    check("mail_identity_configuration", config_mail_identity)
    check("mail_identity_token", mail_token, ("mail_identity_configuration",))
    check("identity_get", identity, ("test_username_configuration",))
    check("entra_lookup", entra, ("identity_get", "graph_token"))
    check("identity_match", identity, ("identity_get", "entra_lookup"))
    check("vip_detection", vip_rules)
    check("business_hours", hours)
    check("force_override", force_rules)
    check("recipient_routing", routing, ("default_recipient_configuration", "soc_recipient_configuration", "exec_recipient_configuration"))
    check("html_generation", render)
    check("email_send", send, ("sender_configuration", "default_recipient_configuration", "mail_identity_token", "html_generation"))
    success = all(c["status"] == "pass" for c in checks.values())
    return _respond({"success": success, "diagnosticId": run_id,
                     "timestamp": datetime.now(timezone.utc).isoformat(), "codeVersion": _version(),
                     "checks": checks, "accountChanges": False, "serviceNowTicketsCreated": False,
                     "notTested": ["Account PATCH", "ServiceNow integration", "Email receipt"]},
                    200 if success else 503)


class DiagnosticCheckError(Exception):
    pass


def _handler(req):
    stage = "parse_request"
    mutation_succeeded = False
    body = None

    def notify_error(message, status, stage, **kwargs):
        response = _error(message, status, stage, **kwargs)
        if (status >= 500 and isinstance(body, dict) and stage != "notification_configuration"
                and not (body.get("method") == "PATCH" and body.get("action") == "Enable")):
            _send_failure_email(body)
        return response

    try:
        try:
            body = req.get_json()
        except ValueError as exc:
            return notify_error("Invalid JSON", 400, stage, exc=exc)
        if isinstance(body, dict) and set(body) == {"test"} and body["test"] is True:
            return _diagnostic()
        stage = "detection_details_filter"
        if isinstance(body, dict):
            # Reject the retired field rather than accidentally bypassing filtering.
            if "summary" in body:
                return notify_error("Use detectionDetails instead of summary", 400, stage)
            if "detectionDetails" in body and not _detection_keywords():
                return notify_error("Missing or empty VIP_DETECTION_KEYWORDS", 503, stage)
            if not _detection_details_matches(body):
                return _respond({"success": True, "skipped": True,
                                 "reason": "Detection details did not match configured keywords",
                                 "accountChanges": False, "serviceNowTicketsCreated": False,
                                 "emailSent": False, "codeVersion": _version()},
                                200, code="skipped", message="Detection details did not match")
        stage = "validate_request"
        username, method = _validate(body)

        stage = "identity_resolve"
        status, resolved = _account_call({"username": username, "method": "GET"})
        if status != 200:
            log_event(logging.WARNING, "identity_validation", originalInput=username,
                      resolvedIdentityUsername=None, resolvedEntraUsername=None,
                      identityValidationResult="identity_lookup_failed")
            return notify_error("Identity user resolution failed", status, stage,
                          upstream=status)
        try:
            resolved_username = canonical_username(resolved, username)
        except ValueError as exc:
            return notify_error(str(exc), 502, stage)

        stage = "entra_lookup"
        status, user, problem = _lookup_graph_user(resolved_username, original_input=username)
        if problem:
            return notify_error(problem, status, stage, upstream=status if status != 400 else None)

        vip = _is_vip(user)
        during_hours = _workday_hours()
        allowed = _can_proceed(body["force"], vip, during_hours)
        send_notification = not (method == "PATCH" and body["action"] == "Enable")

        if send_notification:
            stage = "notification_configuration"
            try:
                recipient = _recipients(vip, method, body["emailTeams"])
            except RuntimeError as exc:
                return notify_error(str(exc), 503, stage)
            if not os.getenv("VIP_MAIL_SENDER", "").strip():
                return notify_error("VIP_MAIL_SENDER is not configured; no account changes made", 503, stage)

            if not os.getenv("VIP_MAIL_CLIENT_ID", "").strip():
                return notify_error("VIP_MAIL_CLIENT_ID is not configured; no account changes made", 503, stage)
            try:
                uuid.UUID(os.environ["VIP_MAIL_CLIENT_ID"].strip())
            except ValueError:
                return notify_error("VIP_MAIL_CLIENT_ID must be a UUID; no account changes made", 503, stage)

        simulation = method == "GET"
        # Render notifications before any write, so invalid incident URLs fail safely.
        stage = "notification_validation"
        if send_notification:
            _mail_html(body, user, "Notification validation", outcome="Validation only")
        decision = {"username": resolved_username, "isVIP": vip,
                    "duringWorkday": during_hours, "canProceed": allowed,
                    "simulation": simulation, "codeVersion": _version()}
        if not allowed:
            if not send_notification:
                return _respond({**decision, "success": False,
                                 "error": "Account operation denied by VIP Logic",
                                 "accountChanges": False, "serviceNowTicketsCreated": False,
                                 "emailAccepted": False},
                                200, code="partial", message="Account not changed")
            stage = "vip_denied_email"
            subject = "[SIMULATION] VIP Account At Risk" if simulation else "VIP Account At Risk"
            _send_email(recipient, subject, _mail_html(
                body, user, template="at_risk"))
            return _respond({**decision, "success": False,
                             "error": "Disable request denied by VIP Logic; notification accepted",
                             "accountChanges": False, "serviceNowTicketsCreated": False,
                             "emailAccepted": True},
                            200, code="partial", message="Account not disabled")

        if simulation:
            stage = "simulation_servicenow_order"
            ticket = _create_simulation_ticket(resolved_username, body)
            mutation_succeeded = True  # A test ticket exists, even though the account is unchanged.
            stage = "simulation_email"
            subject = ("[SIMULATION] VIP Account Has Been Disabled" if vip else
                       f"[SIMULATION] Account Disabled by {body['source']}")
            _send_email(recipient, subject, _mail_html(
                body, user, template="vip_disabled" if vip else "disabled"))
            return _respond({**decision, "success": True, "accountChanges": False,
                             "serviceNowTicketsCreated": True, "serviceNowTarget": "test",
                             "serviceNow": ticket, "emailAccepted": True,
                             "entra": {"id": user.get("id"), "displayName": user.get("displayName"),
                                       "jobTitle": user.get("jobTitle")}, "Identity": resolved},
                            200, code="success", message="Disable simulation completed")

        # Refuse to mutate if notification delivery is not even configured.
        # (Graph permissions and delivery success still require runtime verification.)
        if send_notification and not os.environ.get("VIP_MAIL_SENDER", "").strip():
            return notify_error("VIP_MAIL_SENDER is not configured; no account changes made",
                          503, "notification_configuration")

        # All Graph identity checks and VIP decisions have passed.
        stage = "account_manager_patch"
        patch_request = {name: body[name] for name in (
            "username", "method", "action", "serviceNowTarget", "description", "reference")}
        patch_request["username"] = resolved_username
        status, result = _account_call(patch_request)
        if status != 200:
            return notify_error("Account manager operation did not fully succeed; verify state before retrying",
                          status, stage, partial=bool(isinstance(result, dict) and result.get("partialSuccess")),
                          upstream=status)
        mutation_succeeded = True
        if send_notification:
            stage = "post_patch_email"
            subject = "VIP Account Has Been Disabled" if vip else f"Account Disabled by {body['source']}"
            message_html = _mail_html(body, user, template="vip_disabled" if vip else "disabled")
            _send_email(recipient, subject, message_html)
        return _respond({"success": True, "accountManager": result,
                         "emailAccepted": send_notification, "codeVersion": _version()},
                        200, code="success", message="Account operation completed")
    except DiagnosticFailure as exc:
        return notify_error(str(exc), 502, stage, partial=mutation_succeeded, upstream=exc.status, exc=exc)
    except MailFailure as exc:
        if stage == "simulation_email":
            _send_failure_email(body)
            return _respond({"success": False, "simulation": True, "accountChanges": False,
                             "serviceNowTicketsCreated": True, "emailAccepted": False,
                             "partialSuccess": True, "stage": stage, "upstreamStatus": exc.status,
                             "error": "Test ticket created, but Graph rejected email; verify before retrying",
                             "codeVersion": _version()}, 502, code="fail")
        return notify_error("Email delivery request was rejected by Microsoft Graph", 502,
                      stage, partial=mutation_succeeded, upstream=exc.status, exc=exc)
    except ValueError as exc:
        return notify_error(str(exc), 400, stage, partial=mutation_succeeded, exc=exc)
    except Exception as exc:
        return notify_error("VIP integration failed; inspect Function logs with diagnosticId", 502,
                      stage, partial=mutation_succeeded, exc=exc)


@bp.function_name(name="vip_logic")
@bp.route(
    route=CONFIG["routes"]["vipLogic"],
    methods=["POST"],
    auth_level=func.AuthLevel.FUNCTION
)
def vip_logic(req: func.HttpRequest) -> func.HttpResponse:
    return _handler(req)
