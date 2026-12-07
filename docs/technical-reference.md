# Technical reference

Implementation notes for the sanitized source snapshot, updated December 7, 2026 for the web-app package layout and security-scanning pipeline. See the [project overview](../README.md) for architecture and engineering rationale. This reference covers integration mechanics; production response criteria and privileged exception procedures are intentionally outside its scope.

## Integration contracts

The analyst application exposes lookup and account-action routes. APIM provides the service boundary for account operations and automated response. The Function App registers two Python HTTP handlers inside one deployment:

| Function endpoint | Responsibility |
| --- | --- |
| `POST /api/user_account_manager` | Identity validation, account lookup/change, and disable-related ServiceNow orders |
| `POST /api/vip_logic` | Automated response decisions, simulation, and notification orchestration |

The account API's gateway operations use HTTP POST; the JSON `method` field selects the downstream identity operation. Gateway routing, allowed callers, audiences, products, and subscription values belong to the deployment configuration.

### Account lookup

```json
{
  "username": "example.user",
  "method": "GET"
}
```

The identity service resolves the supplied identifier to a canonical username. The function requires exactly one Graph result, no additional result page or conflicting result count, and a case-insensitive match to `onPremisesSamAccountName`. Successful lookups return the authoritative account response. The web app separately enriches that account with Graph display name, department, and job title.

### Account actions

```json
{
  "username": "example.user",
  "method": "PATCH",
  "action": "DisableReset",
  "description": "Example authorized account response",
  "reference": "Example incident",
  "serviceNowTarget": "test"
}
```

| Action | Account operation | Ticket behavior |
| --- | --- | --- |
| `Enable` | Enable account | No catalog order |
| `DisableReset` | Disable with reset semantics | Catalog order after the expected successful identity response |
| `Disable` | Disable without reset | Catalog order after the expected successful identity response |

The example describes a real account operation with a test ticket destination. It is not a simulation. The web application's primary Disable button maps to `DisableReset`. Its ticket switch selects production or test; it does not disable ticket creation. The web app defaults to production, while the Function App's configured fallback for an omitted destination is test. Integrating clients should select the destination explicitly.

The web app accepts ticket descriptions of 1–2,000 characters. Account-action requests require CSRF validation. The application's public status display distinguishes `ACTIVE`, `DISABLED`, `NOTACTIVE`, and unknown states.

### Automated response and simulation

VIP Logic resolves identity and applies its configured response policy before invoking shared account management. Permitted real operations use the same account actions and ticket integration described above. Notification routing uses configured support recipients and a dedicated Graph mail identity.

The automation workflow's simulation mode leaves account state unchanged. Allowed simulations submit a test ServiceNow order and a simulation notification; deferred simulations can submit a notification without creating a ticket. Simulation therefore has external effects even though it does not mutate the account. This reference does not reproduce a complete automation request or operational policy controls.

## Response interpretation

An HTTP success is not sufficient to establish business success. Automated response may return a business-level denial or skipped result without an HTTP error. Clients should inspect the response body and, where supplied, result headers.

Account-manager responses distinguish lookup, enable, and disable outcomes. Successful disables contain both identity and ServiceNow results. Failure responses can include `stage`, `diagnosticId`, `codeVersion`, `partialSuccess`, and `upstreamStatus`.

The identity change and downstream order are separate operations. A ticket or notification failure can follow a successful identity change; a timeout can leave the outcome uncertain. Verify state before retrying. The web app performs one follow-up lookup on its successful action path, not on every failure path. That check confirms account status, not password-reset completion, ticket fulfillment, or email delivery. Microsoft Graph accepting a mail request does not confirm receipt.

## Configuration inventory

The public examples rename organization-specific modules, environment prefixes, response labels, and secret references. They must be adapted consistently for an independent deployment.

### Web application

The process reads environment variables directly; [`.env.example`](../web-app/.env.example) is documentation and is not automatically loaded.

| Setting | Purpose |
| --- | --- |
| `IDENTITY_APIM_SCOPE` | API audience scope externalized in the public adapter |
| `IDENTITY_APIM_SUBSCRIPTION_KEY` | Product subscription credential |
| `IDENTITY_APIM_GET_URL` | Gateway lookup operation |
| `IDENTITY_APIM_DISABLE_URL` | Gateway account-mutation operation |
| `IDENTITY_APIM_ENABLE_URL` | Gateway account-mutation operation |
| `IDENTITY_VIP_TITLES` | Nonempty JSON list for protected-account classification; deployment-specific values are omitted |
| `IDENTITY_DEBUG_UI` | Enables lookup diagnostics; defaults to false |

App Service Authentication supplies the trusted operator identity. Authentication and group restrictions are deployment controls, not a local FastAPI login implementation. Secure CSRF cookies require HTTPS for browser account actions.

### Function App

[`config/azure.json`](../function-apps/config/azure.json) defines the two routes, placeholder Key Vault name, and default ticket destination. Shared service adapters contain placeholder identity and ServiceNow URLs, catalog ID, and service-account name. Generic Key Vault secret names are `Identity` and `ServiceNow`.

| Setting | Purpose |
| --- | --- |
| `IDENTITY_VIP_TITLES` | Classification configuration required during workflow import |
| `VIP_DETECTION_KEYWORDS` | Deployment-managed detection filtering; operational values are omitted |
| `VIP_MAIL_CLIENT_ID` | Dedicated mail managed identity |
| `VIP_MAIL_SENDER` | Graph sender mailbox |
| `VIP_DEFAULT_RECIPIENT` | Default and failure notifications |
| `VIP_SOC_RECIPIENT` | Security-operations recipients |
| `VIP_EXEC_RECIPIENTS` | Protected-account support recipients |
| `VIP_TEST_USERNAME` | Identity used by explicit integration diagnostics |
| `IDENTITY_DEBUG_ERRORS` | Additional exception metadata in the Functions Development environment |

The platform also requires Functions host/worker configuration, storage appropriate to its hosting plan, managed identities, and the necessary Graph and Key Vault permissions. Local Windows execution needs IANA timezone data. The example environment inventory is not an Azure Functions `local.settings.json` file.

## Diagnostics and version tracking

| Diagnostic | Behavior |
| --- | --- |
| Account-manager `{"probe": true}` | Lightweight reachability response |
| Account-manager `{"test": true}` | Timestamp, endpoint source fingerprint, and outbound-IP check; no account mutation or ticket order |
| VIP `{"test": true}` | Configuration, integration, and rule checks plus one diagnostic email; no account change or ticket order |

Diagnostic flags must be submitted as standalone requests. Integration diagnostics do not establish that a real account modification or ticket order will succeed. VIP diagnostics submit email and do not confirm its receipt.

Displayed request details redact bearer tokens and subscription keys and remove query strings from target URLs. Action details are returned independently of the lookup debug flag. Account fields and upstream response content still require controlled handling.

Structured events record selected identity fields, validation results, request correlation, integration stages, elapsed time, and failure identifiers. Endpoint `codeVersion` values fingerprint individual source files, not an entire release.

The web footer reads build metadata containing commit and pipeline provenance. It distinguishes process startup from deployment time and accepts a deployment receipt only when it matches the expected build. The inspected pipeline generates build metadata but does not itself create that receipt; missing deployment records are displayed as not recorded.

## Local inspection and checks

The production applications are separate Git repositories. This public repository combines their sanitized reference layouts. The web packaging helper assumes a standalone repository root and should not be run against the combined writeup repository. It verifies that both the root `main.py` and `app/main.py` are packaged. The root module re-exports the FastAPI application; routes, templates, services, static assets, and metadata support live under `app/`. Static files are served at `/static`.

Create a separate virtual environment for each application and install its `requirements.txt`. From the corresponding project directory:

```sh
# web-app/
python -m unittest discover -s tests -v
node tests/test_account_controls.js

# function-apps/, with pytest, pytest-socket, and tzdata installed
python -m pytest tests/ --disable-socket -p no:cacheprovider
```

The web application can be started from `web-app/` with `python -m uvicorn main:app` in a deliberately configured development environment. A local server does not reproduce the deployed authentication boundary. Mocked tests are the appropriate starting point for inspecting behavior without calling enterprise services.

The web pipeline selects Python 3.11; the Function App pipeline selects Python 3.14 for CI. These pipeline settings are distinct from the interpreter used for the reference snapshot checks and do not establish a live hosting runtime version.

### Security-scanning pipeline

The [standalone pipeline example](../web-app/azure-pipelines.example.yml) uses placeholder deployment names and includes [pipelines/security-scans.yml](../web-app/pipelines/security-scans.yml) before unit testing. The example must be adapted in a standalone web-app repository; it is not configured to deploy this combined public repository.

The template runs Gitleaks against Git history with redaction, Semgrep with its default ruleset, Checkov against the repository, and pip-audit against requirements.txt. Its boolean enforcement parameter defaults to false, and the parent pipeline does not override it. Each scanner therefore uses continue-on-error in the current configuration. Unit-test, packaging, and branch conditions remain deployment gates. The scanner template does not add a separate results-publication task; scanner output is available in task logs.

### Recorded snapshot checks

On December 7, 2026, the restructured public web-app snapshot passed all 16 Python tests and the JavaScript interface-control checks using the existing Python 3.12 validation environment. The updated packaging test builds a temporary standalone Git fixture, so the two previous deployment-layout skips are no longer needed. The pipeline check reads the sanitized pipeline example. The lifespan test retains fixed UTC values to avoid a clock-resolution race.

The unchanged Function App snapshot previously passed 13 Python tests with sockets disabled on December 6, 2026. Security scanner definitions were reviewed for this refresh; the four security scanners were not run locally, and no clean scan result is implied.

## Implementation boundaries

Platform authentication, gateway authorization, and workflow safeguards have different responsibilities. Group configuration is supported by recorded deployment evidence; the historical authentication investigation did not establish completion of every subsequent interactive sign-in test. This documentation does not imply a fresh live access-control audit.

The runtime contains workflow-specific classification and exception handling. Those details require private operational review and are intentionally not reproduced as public procedures. Distributed operations have no cross-system rollback guarantee. Diagnostic data can include account context despite credential redaction.
