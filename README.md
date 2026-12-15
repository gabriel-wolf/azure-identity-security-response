# Azure Identity Security Response Platform

![Status](https://img.shields.io/badge/Status-In_Production-success)
![Python](https://img.shields.io/badge/Python-3776AB?style=flat&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat&logo=fastapi&logoColor=white)
![Microsoft Azure](https://img.shields.io/badge/Microsoft_Azure-0078D4?style=flat&logo=microsoftazure&logoColor=white)
![Azure Functions](https://img.shields.io/badge/Azure_Functions-0062AD)
![Microsoft Entra ID](https://img.shields.io/badge/Microsoft_Entra_ID-5E5E5E)
![Azure DevOps](https://img.shields.io/badge/Azure_DevOps-0078D7)

## Project overview

Security analysts can investigate a single account or review a list of accounts for **Mass Disable**. The FastAPI application combines directory details with current account status, flags protected accounts, and verifies changes after submission.

Automated security responses use the same account-management services. The platform reports account changes, ServiceNow tickets, and notifications separately so a responder can see which steps still need attention.

## System architecture

```mermaid
---
config:
  themeVariables:
    fontSize: "14px"
  flowchart:
    padding: 6
    nodeSpacing: 22
    rankSpacing: 28
---
flowchart TB
    subgraph Entry["Clients"]
        Analyst["Analysts"]
        Automation["Automation"]
    end

    subgraph Access["Sign-in"]
        Entra["Entra ID"]
        Auth["App Service Auth"]
    end

    subgraph Platform["Azure"]
        Web["FastAPI on App Service"]
        APIM["API Management"]
        subgraph Functions["Function App"]
            VIP["VIP Logic"]
            Account["Account Manager"]
            VIP --> Account
        end
        Vault["Key Vault"]
    end

    subgraph Enterprise["Integrations"]
        Graph["Microsoft Graph"]
        Identity["Identity service"]
        Tickets["ServiceNow"]
    end

    Analyst --> Entra --> Auth --> Web
    Web --> APIM
    Automation --> APIM
    APIM --> Account
    APIM --> VIP
    Web --> Graph
    Account --> Graph
    VIP --> Graph
    Account --> Vault
    Account --> Identity
    Account --> Tickets
    VIP --> Tickets
```

The web application owns the analyst interface and handles investigation, action confirmation, request validation, and follow-up verification. It queries Microsoft Graph directly for directory enrichment and sends account requests through APIM.

APIM centralizes API access and backend authentication. Inside one Function App, Account Manager handles identity validation, account operations, and ticket creation. VIP Logic adds automated response decisions and notifications, reusing Account Manager in process. Both workflows use shared integration services for Graph, Key Vault, the identity backend, and ServiceNow.

This separation keeps interface concerns, response policy, and enterprise integration logic independently maintainable while concentrating account mutation in a shared execution path.

## Core capabilities

| Capability | Engineering implementation |
| --- | --- |
| Centralized identity investigation | Combines authoritative account state and timestamps with Entra display name, department, and job title. |
| Account management | Supports enable, disable with reset, and disable without reset, with follow-up state verification in the analyst workflow. |
| Mass Disable | Merges duplicate accounts, separates failed lookups, and tracks account and ticket outcomes for each row. |
| Automated identity threat response | Processes security-platform requests through a dedicated response workflow backed by shared account-management services. |
| VIP-aware safeguards | Identifies protected accounts using directory data and applies server-side checks for each workflow. |
| Canonical identity validation | Resolves the identity-service account and requires an unambiguous matching Entra identity before mutation. |
| Enterprise workflow integration | Supports optional ServiceNow orders for disable operations and routes automation notifications to configured support teams. |
| Simulation and testing | Exercises response decisions without changing account state, with test ticketing and notification integration. |
| Operational visibility | Provides request diagnostics, structured events, diagnostic identifiers, source fingerprints, and partial-success reporting. |

## Analyst interface

The screenshots show the local application with fictional accounts, a sample protection rule, and simulated service responses. Organization branding and deployment details have been omitted.

### Single Lookup

Search by username or email to see directory details, account status, and the last password change. **Disable** includes a password reset. The additional actions menu offers **Disable (No Reset)** and **Enable**. After a successful request, the app checks the account again to verify the expected status.

<p align="center">
  <img src="imgs/account-lookup.png" width="82%" alt="Single Lookup showing an active demo account and a populated ServiceNow description">
</p>

### Mass Disable

Paste usernames or email addresses separated by line breaks, commas, or semicolons. The lookup accepts lists larger than 50 entries. It ignores blank entries and case-insensitive duplicates, then combines aliases that resolve to the same account.

<p align="center">
  <img src="imgs/mass-disable.png" width="90%" alt="Mass Disable review with three active accounts, one already disabled account, and one failed lookup">
</p>

In this example, one of the three active accounts is protected. The analyst must remove that row or confirm an individual override before proceeding. Already disabled and inactive accounts are excluded. Failed lookups appear separately for investigation.

After confirmation, the app processes accounts one at a time, with or without a password reset. **Stop Remaining Operations** lets the current request finish and skips the remaining accounts. Each row shows the account result, the ServiceNow outcome, and diagnostics for that request.

### Protected accounts

Single Lookup also flags protected accounts and locks both disable options until the analyst confirms an override. The server rechecks protection before applying a change.

<p align="center">
  <img src="imgs/vip-protection.png" width="82%" alt="Protected account banner showing the matched VIP role, locked Disable button, and individual override">
</p>

### ServiceNow ticketing

Both views share the same ticket controls. Analysts can start with a template and edit the ticket text. **Custom Description** remains available even when no templates load. The browser remembers the ticket selection across both views for the session.

Ticket routing is independent of account changes. Analysts can use the same disable workflow with any of three ticket settings.

| Selection | ServiceNow behavior |
| --- | --- |
| Create ServiceNow Ticket | Requests a production ticket. |
| ServiceNow Test Mode | Routes the ticket to the test environment. |
| Both switches off | Skips ticket creation. |

### API diagnostics

When enabled, expandable diagnostics show the lookup request, response status, elapsed time, and returned account state. The example uses a fictional endpoint and sample data.

<p align="center">
  <img src="imgs/api-debug-details.png" width="82%" alt="Expanded lookup diagnostics showing a sample HTTP 200 response and account status">
</p>

## Automated response workflow

```mermaid
---
config:
  themeVariables:
    fontSize: "14px"
  flowchart:
    padding: 6
    nodeSpacing: 22
    rankSpacing: 28
---
flowchart LR
    Event["Request"] --> Validate["Verify identity"]
    Validate --> Decision{"Disable<br/>allowed?"}
    Decision -->|Yes| Remediate["Disable account"]
    Remediate --> Ticket["Create ticket"]
    Ticket --> Notify["Notify support"]
    Decision -->|No| Review["Request review"]
```

The diagram summarizes the automated disable workflow. VIP Logic evaluates incoming detection context and protected-account policy before invoking shared remediation. Deferred protected-account responses can notify support without changing the account. Permitted disable operations coordinate the identity change, ServiceNow order, and notification, retaining incident context throughout the workflow.

Notification configuration and message validation occur before account mutation. Subsequent failures retain stage and partial-success information, allowing operators to distinguish an unchanged account from a completed account change with an incomplete support workflow. Graph acceptance of a notification is tracked separately from delivery confirmation.

Simulation lets teams test response decisions, ServiceNow test orders, and email notifications while leaving account state unchanged.

## Security architecture

Security controls span analyst access, service-to-service communication, identity correlation, and privileged workflow execution.

### Identity and access boundaries

Microsoft Entra ID authenticates analysts through App Service Authentication before requests reach FastAPI. Platform access controls restrict analyst access independently of the application’s account checks.

The application uses managed identities for Graph and APIM access. APIM authorizes callers and authenticates requests to the Function App, keeping downstream credentials out of the browser.

Key Vault supplies credentials for integrations that use service secrets. Automated mail uses a dedicated managed identity, separating notification access from other integration credentials.

### Identity integrity and action safeguards

Before account mutation, the Function App resolves a canonical username through the authoritative identity service and requires exactly one corresponding Graph user with a matching directory account name. Missing, ambiguous, or conflicting identities stop the operation. The validated username is reused for account changes and ticket creation, reducing the risk of acting on different identities across systems.

The analyst application rechecks classification server-side, while automation evaluates protected-account policy before remediation. These checks complement platform access control rather than replacing it.

Account-action requests also require a matching CSRF cookie and request header. The cookie is secure, HTTP-only, and same-site restricted. Server validation constrains supported actions, destinations, and input values. Shared HTTP integration code bounds response sizes and timeouts and refuses redirects that could forward credentials to another destination.

### Failure handling and operational visibility

| Control | Operational purpose |
| --- | --- |
| Credential redaction | Hides bearer tokens and subscription keys in displayed request details. Removes URL query strings from diagnostic targets. |
| Structured identity and execution events | Records validation outcomes, integration stages, timing, and request correlation for troubleshooting. |
| Diagnostic IDs and source fingerprints | Connects failures to their execution context and identifies the endpoint source involved. |
| Partial-success reporting | Distinguishes completed identity changes from downstream ticketing or notification failures. |
| Account-state verification | Separates a successful action response from confirmation of the expected authoritative account status. |

The workflow reports distributed outcomes explicitly because an identity change cannot be treated as automatically rolled back when a later integration fails. Diagnostic payloads remain operational data even when credentials are redacted.

### How an account request reaches the backend

```mermaid
---
config:
  themeVariables:
    fontSize: "14px"
  flowchart:
    padding: 6
    nodeSpacing: 22
    rankSpacing: 28
---
flowchart LR
    Client["App or automation"] --> Check{"Caller<br/>verified?"}
    Check -->|No| Deny["Reject"]
    Check -->|Yes| API{"Product<br/>allowed?"}
    API -->|No| Deny
    API -->|Yes| Auth["Get backend<br/>token"]
    Auth --> Route["Set key and<br/>rewrite path"]
    Route --> Handler["Run function"]
```

For an account lookup, Azure API Management (APIM) checks the application's subscription, source network, and identity. Once the account API approves the product, APIM strips the subscription header and credential query parameters, supplies its own backend token and Function key, and maps the public route to the account handler.

The automated response API excludes the analyst application's product. A request using that same subscription stops at the gateway before the response handler runs.

## Security & Design FAQ

<table>
  <tr>
    <td width="60" align="center"><h2>01</h2></td>
    <td>
      <strong>What happens if an analyst enters both a username and its email alias?</strong>
      <p>Mass Disable groups lookup results by the username returned by the identity service. If both entries resolve to the same account, the analyst sees one row and the app keeps both inputs for reference.</p>
<details>
<summary>View implementation</summary>

```python
canonical_key = account["username"].casefold()
if canonical_key in resolved_by_key:
    resolved_by_key[canonical_key]["matched_inputs"].append(entry)
    continue

account["matched_inputs"] = [entry]
```

</details>
    </td>
  </tr>
  <tr>
    <td align="center"><h2>02</h2></td>
    <td>
      <strong>Why can one protected account pause an entire batch?</strong>
      <p>Both disable options stay locked until the analyst removes each protected account or confirms its individual override. An override applies to one username. The server checks the account’s current directory role again before disabling it.</p>
<details>
<summary>View implementation</summary>

```javascript
function getUnoverriddenVipRows() {
    return getEligibleUnprocessedRows().filter(function (row) {
        return row.dataset.isVip === "true" && !vipOverrideTokens.has(row.dataset.username);
    });
}
```

</details>
    </td>
  </tr>
  <tr>
    <td align="center"><h2>03</h2></td>
    <td>
      <strong>What if another analyst disables an account after the lookup?</strong>
      <p>Before acting on each row, the server refreshes the account status. It skips accounts that are already disabled or inactive and rejects repeat requests for accounts already processed in the same batch.</p>
<details>
<summary>View implementation</summary>

```python
if live_status in ("DISABLED", "NOTACTIVE"):
    return (
        False,
        409,
        "Account is already disabled and excluded from mass execution.",
    )
selection["executed"].add(canonical_key)
return True, 200, None
```

</details>
    </td>
  </tr>
  <tr>
    <td align="center"><h2>04</h2></td>
    <td>
      <strong>How does the app verify that a change took effect?</strong>
      <p>After a successful action request, the app looks up the account again. It compares the result with <code>ACTIVE</code> for an enable or <code>DISABLED</code> for either disable option. If that lookup fails or the status differs, the result remains unverified.</p>
<details>
<summary>View implementation</summary>

```python
observed_status = str(
    latest.get("status") or "UNKNOWN"
).upper()

expected = action_config["expected_status"]
verified = observed_status == expected
```

</details>
    </td>
  </tr>
  <tr>
    <td align="center"><h2>05</h2></td>
    <td>
      <strong>Can an account change succeed if the ServiceNow ticket fails?</strong>
      <p>Yes. A disable can take effect before ServiceNow processes the order. When the backend reports partial success, Mass Disable shows the ticket failure separately and counts the account result as uncertain. Analysts can follow up on the missing ticket without automatically repeating the disable.</p>
<details>
<summary>View implementation</summary>

```javascript
if (data.partial_success === true) {
    countUncertain += 1;
    setRowBadge(row, "[data-account-outcome]", "Disabled (Ticket Failed)", "outcome-uncertain");
    setRowBadge(row, "[data-sn-outcome]", snDisplay.text, snDisplay.css);
}
```

</details>
    </td>
  </tr>
</table>

## CI/CD and testing

The web application and Function App are maintained in separate repositories and deployed through **Azure DevOps using Azure Pipelines**. Modular Python separates request orchestration, enterprise service clients, identity validation, and telemetry. Shared business logic keeps interactive and automated account operations aligned.

| Pipeline | Validation and delivery |
| --- | --- |
| Web application | Runs a reusable security-scanning template, Python unit tests, and JavaScript interface-control checks. Packages committed source with build metadata and deploys a ZIP to App Service. |
| Function App | Runs mocked unit tests with network sockets disabled, publishes test results and coverage, packages committed source, and performs a remote-build deployment. |
| Deployment gates | Requires successful unit tests and packaging on the configured release branch. |
| Version tracking | Associates the web build with its commit and build record. Exposes process startup information and function endpoint source fingerprints for operational correlation. |

The web pipeline runs four security checks before application testing.

| Check | Coverage |
| --- | --- |
| Gitleaks | Secret detection across Git history, with findings redacted |
| Semgrep | Static analysis using its default ruleset |
| Checkov | Infrastructure and configuration scanning |
| pip-audit | Known vulnerabilities in declared Python dependencies |

Tests cover identity handling, duplicate and large batch inputs, protected-account controls, description templates, response decisions, failure paths, interface behavior, and build metadata. External integrations are mocked so automated checks do not modify real accounts or create production tickets.

## Technology stack

| Layer | Technologies |
| --- | --- |
| Analyst application | Python, FastAPI, Jinja2, HTML, CSS, JavaScript |
| Hosting and execution | Azure App Service, Azure Functions |
| Identity and API security | Microsoft Entra ID, App Service Authentication, managed identities, Azure API Management, Azure Key Vault |
| Enterprise integrations | Microsoft Graph, enterprise identity API, ServiceNow |
| Engineering and delivery | Azure DevOps, Azure Pipelines, unittest, pytest, JavaScript tests, coverage reporting, Gitleaks, Semgrep, Checkov, pip-audit |

## Repository structure

```text
README.md                  Architecture, workflows, and engineering overview
docs/technical-reference.md API conventions, configuration, and local checks
imgs/                      Analyst interface screenshots
web-app/
  main.py                  Compatible ASGI entry point
  app/
    main.py                FastAPI routes and application setup
    app_metadata.py        Build and runtime provenance
    config/                ServiceNow description templates
    services/              APIM and Microsoft Graph clients
    templates/             Single Lookup, Mass Disable, and shared controls
    static/                Stylesheets and shared JavaScript
  pipelines/               Reusable security-scanning template
  azure-pipelines.example.yml  Sanitized standalone CI/CD example
  scripts/                 Build packaging
  tests/                   Python and JavaScript checks
function-apps/
  functions/               Account Manager and VIP Logic workflows
  services/                Enterprise integration clients
  shared/                  Identity validation and telemetry
  tests/                   Mocked workflow tests
```

The [technical reference](docs/technical-reference.md) contains implementation details for readers exploring the sanitized source examples.

### Publication notes

Organization-specific names, identities, destinations, and resource identifiers are replaced with generic examples. Credentials, tenant configuration, and sensitive production response criteria are omitted from this documentation. The existing [MIT license and attribution](LICENSE) are preserved.
