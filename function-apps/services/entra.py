import logging
from urllib.parse import urlencode

from azure.identity import DefaultAzureCredential

from services.identity import call_http, parsed_body
from shared.identity_validation import validate_identity
from shared.telemetry import log_event

GRAPH = "https://graph.microsoft.com/v1.0"
GRAPH_SELECT = (
    "id,displayName,givenName,surname,jobTitle,department,companyName,mail,"
    "userPrincipalName,accountEnabled,onPremisesSamAccountName,"
    "onPremisesDomainName,onPremisesUserPrincipalName,onPremisesExtensionAttributes"
)

def _graph_call(method, path, *, params=None, body=None, mail_identity=False):
    if mail_identity:
        from services.mail import _mail_credential
        credential = _mail_credential()
    else:
        credential = DefaultAzureCredential()
    try:
        token = credential.get_token("https://graph.microsoft.com/.default").token
    finally:
        credential.close()
    url = GRAPH + path
    if params:
        url += "?" + urlencode(params)
    status, raw, ctype = call_http(
        method, url, {"Authorization": f"Bearer {token}",
                      "Accept": "application/json", "Content-Type": "application/json",
                      "ConsistencyLevel": "eventual"}, body=body
    )
    return status, parsed_body(raw), ctype


def _lookup_graph_user(username, *, original_input=None):
    escaped = username.replace("'", "''")
    status, value, _ = _graph_call("GET", "/users", params={
        "$filter": f"onPremisesSamAccountName eq '{escaped}'",
        "$select": GRAPH_SELECT,
        "$count": "true",
    })
    if status != 200:
        log_event(logging.WARNING, "identity_validation", originalInput=original_input,
                  resolvedIdentityUsername=username, resolvedEntraUsername=None,
                  identityValidationResult="entra_lookup_failed")
        return status, None, "Microsoft Graph lookup failed"
    users = value.get("value") if isinstance(value, dict) else None
    if (not isinstance(users, list) or len(users) != 1
            or value.get("@odata.nextLink")
            or value.get("@odata.count", 1) != 1):
        log_event(logging.WARNING, "identity_validation", originalInput=original_input,
                  resolvedIdentityUsername=username, resolvedEntraUsername=None,
                  identityValidationResult="entra_unresolved_or_ambiguous")
        return 400, None, "Returned more (or less) than one single user."
    user = users[0]
    try:
        validate_identity(original_input, username, user)
    except ValueError:
        return 400, None, "The username in Entra did not match the username in Identity."
    return 200, user, None
