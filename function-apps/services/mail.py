import html
import logging
import os
from datetime import datetime
from zoneinfo import ZoneInfo
from urllib.parse import quote
from azure.identity import ManagedIdentityCredential
from services.entra import _graph_call

LOG = logging.getLogger("functions.vip_logic")


def _mail_credential():
    client_id = os.getenv("VIP_MAIL_CLIENT_ID", "").strip()
    if not client_id:
        raise RuntimeError("VIP_MAIL_CLIENT_ID is not configured")
    return ManagedIdentityCredential(client_id=client_id)


def _recipient_setting(name):
    value = os.getenv(name, "").strip()
    if not value or not any(v.strip() for v in value.split(",")):
        raise RuntimeError(f"Missing or empty {name}")
    return value


def _recipients(is_vip, method, email_teams):
    if not email_teams:
        return _recipient_setting("VIP_DEFAULT_RECIPIENT")
    return _recipient_setting("VIP_EXEC_RECIPIENTS" if is_vip else "VIP_SOC_RECIPIENT")


def _esc(value):
    return html.escape(str(value or ""), quote=True)


def _mail_html(body, user, heading="", *, outcome="", template="generic"):
    name = str(user.get("displayName") or "")
    if "," in name:
        a, b = name.split(",", 1)
        name = f"{b.strip()} {a.strip()}"
    username = str(user.get("onPremisesSamAccountName") or "")
    incident = body.get("incidentUrl", "")
    link = ""
    if incident:
        if not incident.lower().startswith("https://"):
            raise ValueError("incidentUrl must be HTTPS")
        link = f' (<a href="{_esc(incident)}">{_esc(incident)}</a>)'
    source = _esc(body['source'])
    details = (
        f"<p><b>User:</b><br>Name: {_esc(name)}<br>Email: {_esc(user.get('mail'))}"
        f"<br>Identity: {_esc(username)}<br>Title: {_esc(user.get('jobTitle') or 'Unknown')}</p>"
        f"<p><b>Reason:</b><br>{_esc(body['reason'])}{link}</p>"
    )
    if template == "at_risk":
        intro = (f"{source} has determined the following Executive account is at-risk or already compromised. "
                 "IDENTITY has not disabled the account, so that Support may provide Executive support. "
                 "Please let IDENTITY know if we need to assist with re-securing the account.")
        return f"<p>{intro}</p>" + details
    if template in ("vip_disabled", "disabled"):
        vip = template == "vip_disabled"
        if vip:
            intro = (f"<p>{source} has disabled the following VIP user account, following a High Risk security incident. "
                     "The account was disabled because it was at High Risk or already compromised. "
                     "IDENTITY Analysts will review the incident and relay additional information, if warranted.</p>"
                     '<p><b style="color: rgb(208, 2, 27);">Support Executive Recovery team – Please reach out to the user to initiate a prompt account recovery.</b></p>')
        else:
            intro = f"<p>{source} has determined the following user account is at-risk or already compromised:</p>"
        actions = ["Identity Account Disabled"]
        # GET simulations have historically shown the DisableReset actions by default.
        if body.get("action", "DisableReset") == "DisableReset":
            actions.append("Identity Password Pre-Expired")
        actions.append("Account Recovery Tasks sent to Support Service Desk")
        color = "rgb(253, 0, 31)" if vip else "rgb(229, 16, 42)"
        analyst = "SOC Analyst Actions Needed:" if vip else "Analyst Actions Needed:"
        instructions = ("Review the referenced Incident / Alert<br>Complete remediation<br>Update/Close Threat and Incident")
        return (intro + details + "<p><b>Actions Taken:</b><br>" + "<br>".join(actions) + "</p>"
                + f'<p style="color: {color};"><b>{analyst}</b><br>{instructions}</p>')
    return (f"<p>{_esc(heading)}</p>" + details + f"<p><b>Actions:</b> {_esc(outcome)}</p>"
            f"<p><b>Source:</b> {source}</p>")


def _failure_html(body):
    body = body if isinstance(body, dict) else {}
    timestamp = datetime.now(ZoneInfo("America/Chicago")).strftime("%Y-%m-%dT%H:%M:%S")
    return (f"<p>Something went wrong.</p><br><p>Time: {timestamp}</p>"
            f"<p>Source: {_esc(body.get('source'))}</p><p>User: {_esc(body.get('username'))}</p>"
            f"<p>Method: {_esc(body.get('method'))}</p>")


def _send_failure_email(body):
    if isinstance(body, dict) and body.get("action") == "Enable":
        return
    try:
        subject = "Something Went Wrong (VIPDisableLogic)"
        if isinstance(body, dict) and body.get("method") == "GET":
            subject = "[SIMULATION] " + subject
        # Failure notifications always use the default recipient directly.
        _send_email(_recipient_setting("VIP_DEFAULT_RECIPIENT"),
                    subject, _failure_html(body))
    except Exception:
        LOG.exception("VIP failure notification could not be sent")


def _send_email(recipient_csv, subject, body_html):
    sender = os.environ.get("VIP_MAIL_SENDER", "").strip()
    if not sender:
        raise RuntimeError("VIP_MAIL_SENDER is not configured")
    addresses = [v.strip() for v in recipient_csv.split(",") if v.strip()]
    if not addresses:
        raise RuntimeError("No VIP email recipients configured")
    email = {
        "message": {
            "subject": subject,
            "body": {"contentType": "HTML", "content": body_html},
            "toRecipients": [{"emailAddress": {"address": a}} for a in addresses],
        },
        "saveToSentItems": True,
    }
    status, response, _ = _graph_call(
        "POST", f"/users/{quote(sender, safe='')}/sendMail", body=email, mail_identity=True
    )
    if status != 202:
        LOG.error("Graph sendMail rejected request status=%s", status)
        raise MailFailure(status)


class MailFailure(Exception):
    def __init__(self, status):
        self.status = status
        super().__init__("Microsoft Graph rejected email send request")
