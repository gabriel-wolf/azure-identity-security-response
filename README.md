# Azure Identity Security Response Platform
![Python](https://img.shields.io/badge/Python-3776AB?style=flat&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat&logo=fastapi&logoColor=white)
![Microsoft Azure](https://img.shields.io/badge/Microsoft_Azure-0078D4?style=flat&logo=microsoftazure&logoColor=white)
![Azure Logic Apps](https://img.shields.io/badge/Azure_Logic_Apps-0078D4)
![Azure Functions](https://img.shields.io/badge/Azure_Functions-0062AD)
![Microsoft Entra ID](https://img.shields.io/badge/Microsoft_Entra_ID-5E5E5E)

A Python account investigation and response platform built with Azure App Service, Azure Functions, Microsoft Entra ID, Key Vault, and ServiceNow. A FastAPI analyst interface handles interactive account actions; a separate Function App workflow handles automated VIP-aware response and notifications.

This public writeup reflects the source reviewed on **December 6, 2026**. It describes implementation, not a live Azure deployment audit. The included code is a sanitized reference snapshot: organization names, identity-service terminology, resource names, application identifiers, catalog IDs, service accounts, and destinations are replaced with generic names or placeholders. The original license attribution is retained. Screenshots are sanitized before publication. Deployment artifacts, credentials, and tenant configuration are excluded.

## Contents

- [Architecture](#architecture)
- [Analyst workflow](#analyst-workflow)
- [Function App design](#function-app-design)
- [Automated VIP response](#automated-vip-response)
- [Security and operational visibility](#security-and-operational-visibility)
- [Delivery and validation](#delivery-and-validation)
- [Reference setup and checks](#reference-setup-and-checks)

## Architecture

```mermaid
flowchart TD
    Analyst[Authenticated analyst] --> Auth[App Service Authentication]
    Auth --> Web[FastAPI / Jinja2 web app]
    Web -->|Managed identity| Graph[Microsoft Graph]
    Web -->|POST: bearer token and subscription key| Gateway[Azure API Management]
    Automation[Authorized automation caller] --> Gateway
    Gateway -->|Managed identity and function key| Account[Account-manager blueprint]
    Gateway -->|Separate automation route| VIP[VIP workflow blueprint]
    VIP -->|Shared handler, in process| Account
    Account --> Vault[Azure Key Vault]
    Account --> Graph
    Account --> Identity[Enterprise identity service]
    Account --> Tickets[ServiceNow catalog]
    VIP --> Graph
    VIP --> Tickets
    VIP --> Mail[Graph sendMail / dedicated managed identity]
```

The web app and Function App are the focus of this repository. APIM supplies a controlled integration boundary: the web-app product requires a subscription and validates its allowed caller identity; the API restricts approved products, removes the subscription header before forwarding, obtains a backend token, and supplies a function key. The `/get` and `/patch` gateway operations both accept **HTTP POST** and route to the same account-manager function. The JSON `method` selects the downstream operation.

### APIM integration boundary

APIM's resource discovery, policy fragments, products, and provisioning are maintained separately. The current private gateway configuration remains authoritative; this repository contains no tenant-bound export or deployable policy bundle. Legacy Logic App exports are omitted because they no longer describe the function-based workflows documented here.

The account API's `/invoke`, `/get`, and `/patch` operations all use POST and rewrite to `/api/user_account_manager`. Inherited policy execution matters to product and caller authorization. The gateway obtains its own managed-identity token for the Function App audience and injects a function key from its configured secret reference. Operation policy removes query-string subscription credentials and caller-provided function-code parameters before forwarding. Both backend identity authentication and the trigger's FUNCTION authorization must be satisfied in the deployed environment.

The separate VIP API forwards automation requests to `/api/vip_logic`; web overrides stay inside `/account-action` and the web app's process-local state. All public gateway examples use `gateway.example.invalid`. Resource IDs, subscription values, allowed caller IDs, backend audience IDs, named values, and product provisioning are omitted.

## Analyst workflow

1. An analyst searches for a username or email. The identity backend resolves the supplied input to a canonical username; the Function App validates that identity against Microsoft Graph before returning the account record.
2. The web app queries Graph using that canonical username and combines display name, department, and job title with authoritative account status and timestamps.
3. The interface distinguishes `ACTIVE`, `DISABLED`, `NOTACTIVE`, and unknown status. A configured, case-insensitive substring match against job title identifies VIP accounts. Missing job titles produce an **unverified** warning.
4. The analyst chooses an account action and can select a reason template or edit the ticket description. Descriptions must contain 1–2,000 characters.
5. The server re-resolves the account, refreshes directory/VIP information, validates the request, and submits the action through APIM. On a successful response without a detected business error, it performs one fresh status lookup and reports verification separately from request acceptance.

| Interface action | Backend action | Expected verification state |
| --- | --- | --- |
| Disable | `DisableReset` | `DISABLED` |
| Enable | `Enable` | `ACTIVE` |
| Disable (No Reset) | `Disable` | `DISABLED` |

### Regular account lookup

![Regular account lookup with directory details, account status, and action controls](imgs/account-lookup.png)

A regular-user lookup brings account state and directory context into the analyst interface without changing the account.

The primary Disable button requests a disable with password reset semantics. Enable and disable without reset are available from the additional-actions menu. A verified disabled state confirms account status; it does not independently prove password reset, ticket completion, or email delivery.

### VIP override in the web app

![VIP account lookup showing the protected-account warning and override control](imgs/vip-protection.png)

Confirmed VIPs initially have disable controls blocked. An authenticated analyst can explicitly select **Override VIP Protection** and confirm the warning. The server issues an HMAC token bound to the Easy Auth operator ID, canonical account, and current CSRF cookie, provided that account is the operator's current server-recorded selection. Disable requests for a confirmed VIP must include the matching token.

The token and selection state are process-local. A process restart or a subsequent page render that rotates the operator's CSRF/selection state invalidates the prior override. This is not a separately approved role, a one-use authorization, or a durable multi-instance session mechanism. Authentication and operator access policy depend on the App Service deployment; the application trusts the platform-supplied identity header.

**Missing job titles do not block disable actions in the current implementation.** The interface warns that VIP status is unverified, and the server requires an override only for a confirmed VIP. Lookup failures still stop the action. The account-manager function itself validates identity but does not enforce the web app's VIP override; authorized direct callers follow their own access and workflow controls.

### ServiceNow destination selection

The current interface labels its switch **Create ServiceNow Ticket**, but its actual behavior is destination selection:

| Switch state | Payload destination | Effect after a successful disable |
| --- | --- | --- |
| On (default) | `production` | Create a production catalog order |
| Off | `test` | Create a test catalog order |

The choice persists in browser session storage. Both settings perform the real identity change. Off does not suppress a ticket, and it is not a dry run. Enable does not create a catalog order. The web app defaults to production, whereas the Function App's configured fallback for an omitted disable destination is test; explicit requests avoid that ambiguity.

## Function App design

The Python v2 entry point registers two HTTP-triggered blueprints, both using `FUNCTION` authentication:

| Endpoint | Responsibility |
| --- | --- |
| `POST /api/user_account_manager` | Canonical identity validation, account lookup/change, and disable-related ServiceNow orders |
| `POST /api/vip_logic` | Automated response decisions, time-window protection, simulation, recipient routing, and notifications |

Business orchestration lives in `functions/`; downstream integrations live in `services/`; identity validation and structured telemetry live in `shared/`. JSON configuration supplies route names, the vault name, and the fallback ticket destination.

### Canonical identity validation

The identity service can resolve usernames, email addresses, aliases, or full names. The function requires a single valid canonical username before continuing. Graph must return exactly one user, with no additional result page and no conflicting result count, whose `onPremisesSamAccountName` matches case-insensitively. Missing, ambiguous, or mismatched identities stop processing before account changes, orders, or normal workflow notifications. The VIP workflow can separately send a failure notification for qualifying integration errors.

The canonical username is reused for PATCH operations and ServiceNow orders. The web app also checks Graph result cardinality for its own enrichment. The stronger explicit cross-system identity-match check is in the Function App.

### Account-manager contract

All calls below use HTTP POST. The body determines the identity operation:

```json
{
  "username": "example.user",
  "method": "GET"
}
```

```json
{
  "username": "example.user",
  "method": "PATCH",
  "action": "DisableReset",
  "description": "Account disabled due to security concerns.",
  "reference": "IDENTITY",
  "serviceNowTarget": "test"
}
```

The function retrieves identity-service and, when needed, ServiceNow credentials from Key Vault using Azure credentials. It resolves and validates identity before mutation. A successful lookup returns the authoritative response; Enable returns the identity PATCH response. A successful disable returns both identity and ServiceNow results. A catalog order is attempted only after the identity PATCH returns the expected HTTP 200.

These operations are not transactional. If the account changes but ticketing fails, the response includes stage, diagnostic ID, and partial-success information. A timeout can leave the outcome uncertain. The UI does not perform its success-path verification after every error; operators must independently verify state before retrying a failed or uncertain action.

## Automated VIP response

The VIP endpoint is separate from the analyst UI. It calls the shared account-manager handler in process; it does not call the web app or use its override tokens.

| Rule | Current behavior |
| --- | --- |
| Title classification | Case-insensitive substring matching against configured titles; a missing title is treated as non-VIP here |
| Protection window | 08:00 inclusive to 20:00 exclusive, America/Chicago, every day including weekends |
| Decision | Proceed if `force` is true, the account is not VIP, or the request is outside the protection window |
| `detectionDetails` | Optional; when present, requires configured keywords and a case-insensitive substring match |
| Nonmatching detection | Return a successful skipped result without account changes, tickets, or email |
| Retired fields | `summary` is rejected; validated workflow requests must not include `target` |
| Notification routing | `emailTeams=false` uses the default recipient; true routes VIPs to executive support and other accounts to security operations |
| Enable | Subject to the same decision rule, but does not send normal workflow mail or create a ticket |

An unforced VIP request inside the window is denied. For disable/simulation paths, the workflow sends an at-risk notification and returns an HTTP 200 business-level denial (`success: false`, `resultCode: partial`). Clients must inspect the body and result headers rather than treating any HTTP 200 as completed remediation.

An allowed PATCH performs the account operation and, for disable actions, sends the configured notification. Mail uses a dedicated user-assigned managed identity with Graph access. Notification configuration and HTML/link validation occur before the write; successful Graph `202` acceptance is not proof of delivery. A mail failure after an account change or test order is reported as partial success.

### Simulation is different from a test ticket destination

On the VIP endpoint, body `method: GET` with `serviceNowTarget: test` simulates the account change. If allowed by the decision rules, it creates a **real test ServiceNow order** and submits a simulation email, while leaving the account unchanged. A denied simulation sends the at-risk notification without creating a ticket.

```json
{
  "username": "example.user",
  "method": "GET",
  "serviceNowTarget": "test",
  "force": false,
  "emailTeams": false,
  "source": "Example security automation",
  "reason": "Example suspicious sign-in",
  "description": "Simulation of account response",
  "reference": "Example incident",
  "incidentUrl": "https://security.example.invalid/incidents/example",
  "detectionDetails": "Example configured detection keyword"
}
```

For a real operation, use `method: PATCH` and a supported `action`. Required booleans are `force` and `emailTeams`; required text fields include `source`, `reason`, `description`, and `reference`. The optional incident URL must use HTTPS. The example detection text must match the deployment's configured keywords or the workflow skips it.

## Security and operational visibility

| Boundary | Implementation |
| --- | --- |
| Browser to web app | Deployment-managed authentication; secure, HTTP-only, same-site CSRF cookie plus matching request header for account actions |
| Web app to Graph/APIM | Managed identity tokens; APIM also requires a subscription key held server-side |
| APIM to Function App | Backend managed-identity token plus function key; deployment authentication remains a separate responsibility |
| Function to integrations | Key Vault credentials for identity and ticketing; Azure credentials for Graph; dedicated managed identity for mail |
| Identity safety | Canonical username validation and an exact one-user Graph correlation before mutation |
| HTTP integration | Bounded responses and timeouts; the Function App transport refuses redirects rather than forwarding credentials |
| Failure visibility | Stages, diagnostic IDs, request correlation, endpoint source fingerprints, and partial-success reporting |

The UI has expandable request/response diagnostics. Request headers redact bearer tokens and subscription keys, and displayed URLs omit query strings. Lookup debug visibility is controlled by `IDENTITY_DEBUG_UI`; action details are returned independently of that flag. Payloads, responses, identity-validation events, and upstream error text can still contain account or operational data. Redacted credentials do not make live diagnostics safe to publish.

`codeVersion` identifies the relevant endpoint file, not the entire application build. The web footer separately shows commit/build information, a validated matching deployment receipt when available, and process startup time in Central time. Missing records are shown as local or not recorded rather than inferred.

### API diagnostics in the interface

![Expanded API request and response diagnostics with identifying details obscured](imgs/api-debug-details.png)

The expanded diagnostics provide request and response context for an account lookup; viewing them does not require an account change.

### Explicit diagnostics

| Request body | Endpoint | Side effects / limits |
| --- | --- | --- |
| `{"probe": true}` | Account manager | Lightweight reachability response |
| `{"test": true}` | Account manager | Timestamp, endpoint fingerprint, and outbound-IP diagnostic; does not exercise an account PATCH or ticket order |
| `{"test": true}` | VIP | Integration/configuration and rule checks, plus one diagnostic email to the default recipient; no account change or ticket; does not confirm email receipt |

Diagnostic requests are not substitutes for end-to-end operation verification. The VIP test is not side-effect-free because it submits email.

## Delivery and validation

Both applications are deployed through **Azure DevOps using Azure Pipelines**. Their pipelines run automated tests before packaging and deployment, and deployment is gated on successful checks and the configured release branch.

The current web pipeline selects Python 3.11, runs Python unittest and Node interface-control tests, packages committed source with generated build metadata, and deploys a ZIP from its configured release branch. Packaging checks include the Uvicorn dependency and the remote-build setting. The footer reader supports version-specific deployment receipts; the inspected pipeline does not itself write such a receipt.

The current function pipeline selects Python 3.14 for CI, installs pinned dependencies, runs pytest with sockets disabled, publishes JUnit results and coverage, then packages committed source and performs a remote-build deployment after successful checks. CI's selected interpreter is not evidence of the live Function App runtime version. The source project's older README still describes a pipeline without tests; this writeup follows the current pipeline file.

This public repository intentionally does not include tenant-bound deployment scripts or executable deployment pipelines. The sanitized runtime and existing mocked tests are provided for inspection. Environment settings, directory layout, and local test commands are included below.

## Reference setup and checks

These files are sanitized source examples, not a ready-to-deploy installation. Configure your own identities, permissions, platform authentication, network access, secret storage, endpoints, and ticket catalog before adapting them. The web app expects App Service Authentication to authenticate operators and protect its trusted identity headers. Running it locally does not reproduce that boundary.

### Repository layout

```text
web-app/
  main.py                       FastAPI routes, CSRF, VIP override, verification
  identity_apim.py               Managed-identity APIM client
  entra_users.py                 Graph enrichment
  app_metadata.py               Build/deployment/startup footer
  templates/                    Analyst UI and browser logic
  scripts/pipeline_metadata.py   Original standalone-project packaging helper
  tests/                        Existing mocked Python and JavaScript checks
function-apps/
  function_app.py                Blueprint registration
  configuration.py              Configuration validation
  config/azure.json              Placeholder vault and route configuration
  functions/                    Account manager and VIP orchestration
  services/                     Identity, Graph, ServiceNow, and email clients
  shared/                       Identity validation and telemetry
  tests/                        Existing mocked function tests
```

The production projects are separate repositories. The web packaging helper assumes its project files are at the Git repository root; do not invoke it against this combined writeup repository. Deployment scripts, pipeline resource bindings, generated build receipts, archives, logs, and branded icons are intentionally excluded. Sanitized interface screenshots are stored in `imgs/`.

### Web application configuration

[`.env.example`](web-app/.env.example) lists the sanitized environment names. The code reads the process environment; it does not automatically load this file.

| Setting | Purpose |
| --- | --- |
| `IDENTITY_APIM_SCOPE` | Target API scope; the public adaptation externalizes the original deployment-specific audience |
| `IDENTITY_APIM_SUBSCRIPTION_KEY` | APIM product subscription credential |
| `IDENTITY_APIM_GET_URL` | POST lookup operation |
| `IDENTITY_APIM_DISABLE_URL` | POST account-mutation operation |
| `IDENTITY_APIM_ENABLE_URL` | POST account-mutation operation |
| `IDENTITY_VIP_TITLES` | Required nonempty JSON list of nonblank protected-title strings |
| `IDENTITY_DEBUG_UI` | Lookup debug display; defaults to false |

The app mounts an empty `imgs/` directory for layout compatibility; the organization-specific favicon reference was removed. Run from `web-app/` using `python -m uvicorn main:app` only with a deliberately configured development environment. Secure CSRF cookies require HTTPS for account-action requests. The active UI action path uses `call_identity_api(..., http_method="POST")`; legacy helper functions in the client module are retained from source but are not the UI's dispatch path.

### Function application configuration

[`config/azure.json`](function-apps/config/azure.json) defines the two route names, a placeholder Key Vault name, and the default ServiceNow target (`test`). The public adapter uses generic `Identity` and `ServiceNow` secret names. Identity and ticket endpoints, catalog ID, and Basic-auth service-account name are placeholders in `services/identity.py` and `services/servicenow.py`; replace them only in your private adaptation.

| Setting | Purpose |
| --- | --- |
| `IDENTITY_VIP_TITLES` | JSON list of protected job-title substrings; required at blueprint import |
| `VIP_DETECTION_KEYWORDS` | Comma-separated case-insensitive detection substrings |
| `VIP_MAIL_CLIENT_ID` | Dedicated mail managed-identity client ID |
| `VIP_MAIL_SENDER` | Graph mailbox used for sendMail |
| `VIP_DEFAULT_RECIPIENT` | Default/failure notification recipient; diagnostics require one address |
| `VIP_SOC_RECIPIENT` | Security-operations notification recipients |
| `VIP_EXEC_RECIPIENTS` | VIP support notification recipients |
| `VIP_TEST_USERNAME` | Account used by explicit VIP integration diagnostics |
| `IDENTITY_DEBUG_ERRORS` | Extra exception metadata only when Functions environment is Development |

An example settings inventory is in [`.env.example`](function-apps/.env.example). It is documentation, not an Azure Functions `local.settings.json` file and not automatically loaded. The platform also needs its normal Functions worker/host configuration, storage as required by the chosen hosting plan, and managed-identity/Graph/Key Vault permissions. Windows local execution needs IANA timezone data for `America/Chicago` (for example, the `tzdata` package).

The public naming replacements include module names, environment prefixes, response keys, secret names, and diagnostic labels. Integrating clients must use their own consistent contract; these renamed examples are not byte-compatible exports of a private environment.

### Offline tests

Use separate virtual environments and run each suite from its own project directory. Install that directory's `requirements.txt` into its environment first. These commands exercise mocked integrations, not live account actions:

```sh
# From web-app/
python -m unittest discover -s tests -v
node tests/test_account_controls.js

# From function-apps/, after installing pytest, pytest-cov, pytest-socket, and tzdata
python -m pytest tests/ --disable-socket -p no:cacheprovider
```

Two original web deployment checks are explicitly skipped: they require the private standalone Git repository and its omitted pipeline. Mocked packaging validation remains enabled.

The web tests cover override binding, unverified titles, account-action mapping, descriptions, destination persistence, rendered states, and build metadata. Function tests cover account and VIP workflows with external integrations mocked. Do not substitute HTTP calls to a live diagnostic endpoint for these offline tests: VIP diagnostics send mail, and an allowed VIP GET simulation creates a test ticket.

### Publication boundary

Reserved `.invalid` domains and synthetic IDs replace operational destinations and identifiers. Public Microsoft Graph endpoints and generic protocol names remain so the design is understandable. The existing MIT attribution remains intact. The interface screenshots show regular-user lookup, VIP lookup, and API diagnostics; no account-change screenshot is required.

This refresh changes the working tree only. It does not scrub earlier Git commits, remove previously published copies, rotate credentials, or change remote repository settings. Review Git history separately before publishing if historical exposure is a concern.

### Snapshot validation

Validated on December 6, 2026 with Python 3.12 in an isolated environment: 14 web Python tests passed, 2 private deployment-layout tests explicitly skipped, 13 Function App tests passed with sockets disabled, and the Node interface-control checks passed. The copied web lifespan test uses fixed UTC clock values to avoid a Windows clock-resolution race; runtime behavior is unchanged. Python syntax, JSON parsing, local Markdown links, known organization terminology, credential patterns, and 29 source deployment identifiers were checked. This is validation of the sanitized files, not a live-service test or a Git-history audit.

**Technology stack:** Python, FastAPI, Jinja2, JavaScript, Azure App Service, Azure Functions, API Management, managed identities, Key Vault, Microsoft Graph, Microsoft Entra ID, ServiceNow, and Azure DevOps / Azure Pipelines.
