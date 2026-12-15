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
flowchart TB
    subgraph Entry["Independent entry points"]
        Analyst["Security analysts"]
        Automation["Automated security platforms"]
    end

    subgraph Access["Analyst access"]
        Entra["Microsoft Entra ID"]
        Auth["App Service Authentication"]
    end

    subgraph Platform["Azure response platform"]
        Web["Azure App Service<br/>FastAPI web application"]
        APIM["Azure API Management<br/>Centralized API gateway"]
        subgraph Functions["Azure Function App"]
            VIP["VIP Logic<br/>Automated response workflow"]
            Account["Account Manager<br/>Shared account-management logic"]
            VIP --> Account
        end
        Vault["Azure Key Vault"]
    end

    subgraph Enterprise["Enterprise integrations"]
        Graph["Microsoft Graph<br/>Directory context and notifications"]
        Identity["Enterprise identity service<br/>Account state and remediation"]
        Tickets["ServiceNow<br/>Recovery and support workflows"]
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
| VIP-aware safeguards | Uses directory context for protected-account warnings, server-side checks, and workflow-specific response decisions. |
| Canonical identity validation | Resolves the identity-service account and requires an unambiguous matching Entra identity before mutation. |
| Enterprise workflow integration | Supports optional ServiceNow orders for disable operations and routes automation notifications to configured support teams. |
| Simulation and testing | Exercises response decisions without changing account state, with test ticketing and notification integration. |
| Operational visibility | Provides request diagnostics, structured events, diagnostic identifiers, source fingerprints, and partial-success reporting. |

## Analyst interface

The screenshots show the local application with fictional accounts, a sample protection rule, and simulated service responses. Organization branding and deployment details have been omitted.

### Single Lookup

Search by username or email to see directory details, account status, and the last password change. **Disable** includes a password reset. The additional actions menu offers **Disable (No Reset)** and **Enable**. After a successful request, the app checks the account again to verify the expected status.

![Single Lookup showing an active demo account and a populated ServiceNow description](imgs/account-lookup.png)

### Mass Disable

Paste usernames or email addresses separated by line breaks, commas, or semicolons. The lookup accepts lists larger than 50 entries. It ignores blank entries and case-insensitive duplicates, then combines aliases that resolve to the same account.

![Mass Disable review with three active accounts, one already disabled account, and one failed lookup](imgs/mass-disable.png)

In this example, one of the three active accounts is protected. The analyst must remove that row or confirm an individual override before proceeding. Already disabled and inactive accounts are excluded. Failed lookups appear separately for investigation.

After confirmation, the app processes accounts one at a time, with or without a password reset. **Stop Remaining Operations** lets the current request finish and skips the remaining accounts. Each row reports the account result and ServiceNow outcome separately. If verification is uncertain, the analyst can inspect the row diagnostics and check the account before retrying.

### Protected accounts

Single Lookup also flags protected accounts and locks both disable options until the analyst confirms an override. The server rechecks protection before applying a change.

![VIP warning for a fictional protected role with Disable locked and an individual override available](imgs/vip-protection.png)

### ServiceNow ticketing

Both views share the same ticket controls. Analysts can start with a template and edit the ticket text. **Custom Description** remains available even when no templates load. The browser remembers the ticket selection across both views for the session.

| Selection | Effect on a disable request |
| --- | --- |
| Create ServiceNow Ticket | Requests a production ticket. |
| ServiceNow Test Mode | Routes the ticket to the test environment. |
| Both switches off | Skips ticket creation. |

> [!WARNING]
> **All three settings perform live account changes.** ServiceNow Test Mode affects only ticket routing. If a ticket fails, check the account status before repeating the action.

### API diagnostics

When enabled, expandable diagnostics show the lookup request, response status, elapsed time, and returned account state. The example uses a fictional endpoint and sample data.

![Expanded lookup diagnostics showing a sample HTTP 200 response and account status](imgs/api-debug-details.png)

## Automated response workflow

```mermaid
flowchart LR
    Event["Security-platform request"] --> Validate["Resolve and validate identity"]
    Validate --> Decision{"Evaluate response policy<br/>and protected-account context"}
    Decision -->|Remediation permitted| Remediate["Shared account remediation"]
    Remediate --> Ticket["Create recovery ticket<br/>for disable operations"]
    Ticket --> Notify["Submit response notification"]
    Decision -->|Protected response deferred| Review["Notify support for review"]
```

The diagram summarizes the automated disable workflow. VIP Logic evaluates incoming detection context and protected-account policy before invoking shared remediation. Deferred protected-account responses can notify support without changing the account. Permitted disable operations coordinate the identity change, ServiceNow order, and notification, retaining incident context throughout the workflow.

Notification configuration and message validation occur before account mutation. Subsequent failures retain stage and partial-success information, allowing operators to distinguish an unchanged account from a completed account change with an incomplete support workflow. Graph acceptance of a notification is tracked separately from delivery confirmation.

**Simulation leaves account state unchanged.** An allowed simulation can still create a real order in the ServiceNow test environment and submit an email.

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
flowchart TB
    Client["Account application or automation"] --> Check{"Subscription, network and<br/>identity checks passed?"}
    Check -->|No| Deny["Reject at gateway"]
    Check -->|Yes| API{"Product approved for this API?"}
    API -->|No| Deny
    API -->|Yes| Auth["Remove subscription header and<br/>obtain backend identity token"]
    Auth --> Route["Set Function key, remove credential<br/>query parameters and rewrite path"]
    Route --> Handler["Invoke the selected Function handler"]
```

For an account lookup, Azure API Management (APIM) checks the application's subscription, source network, and identity. The account API accepts the analyst application's product. APIM then maps the public route to the account handler and supplies its own backend credentials.

The automated response API excludes the analyst application's product. A request using that same subscription stops at the gateway before the response handler runs.

## Security & Design FAQ

The examples use fictional product names and placeholder values. Each excerpt illustrates one part of the design.

<table>
  <tr>
    <td width="60" align="center"><h2>01</h2></td>
    <td>
      <strong>How is access to individual APIs controlled?</strong>
      <p>Each client group uses a subscription tied to an APIM product. The product defines which APIs the subscription covers. Each API also checks the product against its own approved list.</p>
<details>
<summary>View implementation</summary>

```xml
<!-- Account API inbound policy -->
<set-variable name="allowedProductIds" value="|account-app|engineering|" />
<include-fragment fragment-id="require-approved-product" />

<!-- Automated response API inbound policy -->
<set-variable name="allowedProductIds" value="|automation|engineering|integration|" />
<include-fragment fragment-id="require-approved-product" />
```

</details>
    </td>
  </tr>
  <tr>
    <td align="center"><h2>02</h2></td>
    <td>
      <strong>What prevents unauthorized use of a valid subscription key?</strong>
      <p>The gateway also checks the source network and caller identity where required. For an account lookup, the application presents a Microsoft Entra token. APIM checks that the token targets the gateway and identifies an approved caller.</p>
<details>
<summary>View implementation</summary>

```xml
<include-fragment fragment-id="approved-source-network" />
<validate-azure-ad-token tenant-id="{{example-tenant-id}}"
                         header-name="Authorization"
                         failed-validation-httpcode="401">
  <audiences>
    <audience>api://example-gateway</audience>
  </audiences>
  <required-claims>
    <claim name="oid" match="any">
      <value>{{example-caller-object-id}}</value>
    </claim>
  </required-claims>
</validate-azure-ad-token>
```

See the [Microsoft Entra token validation policy](https://learn.microsoft.com/en-us/azure/api-management/validate-azure-ad-token-policy).

</details>
    </td>
  </tr>
  <tr>
    <td align="center"><h2>03</h2></td>
    <td>
      <strong>Why does the gateway require product-scoped subscriptions?</strong>
      <p>APIM skips product policies for subscriptions scoped to a single API or all APIs, including the built-in all-access subscription. The API therefore checks for an approved product itself. A missing or unapproved product stops the request.</p>
<details>
<summary>View implementation</summary>

The shared fragment checks for a complete product ID. The surrounding delimiters prevent a short name from matching part of a longer name.

```xml
<fragment>
  <choose>
    <when condition='@{
        if (context.Subscription == null || context.Product == null ||
            String.IsNullOrEmpty(context.Product.Id)) {
            return true;
        }
        var allowed = context.Variables.GetValueOrDefault&lt;string&gt;("allowedProductIds", "");
        return !allowed.Contains("|" + context.Product.Id + "|");
    }'>
      <return-response>
        <set-status code="403" reason="Forbidden" />
      </return-response>
    </when>
  </choose>
</fragment>
```

See [APIM subscription scopes](https://learn.microsoft.com/en-us/azure/api-management/api-management-subscriptions#scope-of-subscriptions) and [policy expressions](https://learn.microsoft.com/en-us/azure/api-management/api-management-policy-expressions).

</details>
    </td>
  </tr>
  <tr>
    <td align="center"><h2>04</h2></td>
    <td>
      <strong>How does Mass Disable avoid processing the same account twice?</strong>
      <p>The app removes repeated inputs before lookup. It then groups results by the username returned by the identity service. A username and an email alias can appear in the same submission and still produce one action row.</p>
<details>
<summary>View implementation</summary>

```python
canonical_key = account["username"].casefold()
if canonical_key in resolved_by_key:
    resolved_by_key[canonical_key]["matched_inputs"].append(entry)
    continue

account["matched_inputs"] = [entry]
resolved_by_key[canonical_key] = account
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
