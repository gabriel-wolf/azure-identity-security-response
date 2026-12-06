from services.identity import MAX_RESPONSE_BYTES, call_http, parsed_body, secrets_client, get_secret

SERVICENOW_URLS = {
    "production": "https://tickets.example.invalid/api/sn_sc/servicecatalog/items/00000000000000000000000000000000/order_now",
    "test": "https://tickets-test.example.invalid/api/sn_sc/servicecatalog/items/00000000000000000000000000000000/order_now",
}


def create_order(username, body, target, password):
    payload = {
        "sysparm_quantity": "1",
        "variables": {
            "user_name": username,
            "description": body.get("description", ""),
            "reference": body.get("reference", ""),
        },
    }
    return call_http(
        "POST", SERVICENOW_URLS[target],
        {"Accept": "application/json", "Content-Type": "application/json"},
        body=payload, basic_auth=("example-service-account", password), destination="servicenow",
    )

def _create_simulation_ticket(username, body):
    """Submit only to the existing ServiceNow test catalog endpoint; never patch Identity."""
    if body.get("serviceNowTarget") != "test":
        raise ValueError("VIP GET simulation requires serviceNowTarget=test")
    url = SERVICENOW_URLS["test"]
    if not url or url == SERVICENOW_URLS.get("production"):
        raise RuntimeError("ServiceNow test endpoint is missing or equals production")
    password = get_secret(secrets_client(), "ServiceNow")
    payload = {"sysparm_quantity": "1", "variables": {
        "user_name": username,
        "description": "[SIMULATION — NO ACCOUNT CHANGE] " + body["description"],
        "reference": body["reference"],
    }}
    status, raw, _ = call_http(
        "POST", url, {"Accept": "application/json", "Content-Type": "application/json"},
        body=payload, basic_auth=("example-service-account", password))
    if not 200 <= status < 300 or len(raw) > MAX_RESPONSE_BYTES:
        raise DiagnosticFailure(status, "ServiceNow test order did not return a valid success response; verify before retrying")
    return parsed_body(raw)


class DiagnosticFailure(Exception):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)
