# Azure Identity Security Response Platform

![Python](https://img.shields.io/badge/Python-3776AB?style=flat&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat&logo=fastapi&logoColor=white)
![Microsoft Azure](https://img.shields.io/badge/Microsoft_Azure-0078D4?style=flat&logo=microsoftazure&logoColor=white)
![Azure Functions](https://img.shields.io/badge/Azure_Functions-0062AD)
![Microsoft Entra ID](https://img.shields.io/badge/Microsoft_Entra_ID-5E5E5E)
![Azure DevOps](https://img.shields.io/badge/Azure_DevOps-0078D7)

## Project overview

An enterprise identity security response platform that brings **analyst-driven account management and automated security response onto shared backend infrastructure**. It combines a FastAPI analyst application, a centralized API gateway, and serverless response workflows with enterprise identity, ticketing, and notification systems.

The engineering challenge is coordinating privileged account operations across systems with different identity records, authentication models, and failure modes. The platform resolves a canonical identity before taking action, applies workflow-specific safeguards, and reports account, ticketing, and notification outcomes separately. This gives analysts and automation a consistent account-management foundation while preserving distinct response decisions for each entry point.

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

The web application owns the analyst experience: investigation, action confirmation, request validation, and follow-up account-state verification. It queries Microsoft Graph directly for directory enrichment and sends account requests through APIM.

APIM centralizes API access and backend authentication. Inside one Function App, Account Manager handles identity validation, account operations, and ticket creation. VIP Logic adds automated response decisions and notifications, reusing Account Manager in process rather than maintaining a second remediation implementation. Both workflows use shared integration services for Graph, Key Vault, the identity backend, and ServiceNow.

This separation keeps interface concerns, response policy, and enterprise integration logic independently maintainable while concentrating account mutation in a shared execution path.

## Core capabilities

| Capability | Engineering implementation |
| --- | --- |
| Centralized identity investigation | Combines authoritative account state and timestamps with Entra display name, department, and job title. |
| Account management | Supports enable, disable with reset, and disable without reset, with follow-up state verification in the analyst workflow. |
| Automated identity threat response | Processes security-platform requests through a dedicated response workflow backed by shared account-management services. |
| VIP-aware safeguards | Uses directory context for protected-account warnings, server-side checks, and workflow-specific response decisions. |
| Canonical identity validation | Resolves the identity-service account and requires an unambiguous matching Entra identity before mutation. |
| Enterprise workflow integration | Creates ServiceNow catalog orders for successful disable operations and routes automation notifications to configured support teams. |
| Simulation and testing | Exercises response decisions without changing account state, with test ticketing and notification integration. |
| Operational visibility | Provides request diagnostics, structured events, diagnostic identifiers, source fingerprints, and partial-success reporting. |

## Analyst interface

### Account investigation

![Regular account lookup with directory details, account status, and action controls](imgs/account-lookup.png)

A single view brings account status, directory context, and response controls together. Analysts can choose a reason template or supply an explanation for the associated support workflow.

### Protected-account safeguards

![VIP account lookup with a protected-account warning and restricted action controls](imgs/vip-protection.png)

Protected-account warnings make VIP context visible before an action. The backend refreshes identity and classification data before processing sensitive requests, so decisions do not depend solely on browser state.

### API diagnostics

![Account lookup request and response diagnostics with identifying details obscured](imgs/api-debug-details.png)

Expandable diagnostics show the lookup request, response status, timing, and returned account state. This supports investigation of integration failures without performing an account change.

After a successful account-action response, the application performs a fresh lookup and distinguishes request acceptance from a verified account state. The ServiceNow destination selector changes where tickets are created; selecting a test destination does **not** simulate or suppress the underlying account operation.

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

**Simulation leaves account state unchanged.** An allowed simulation can still create a real order in the ServiceNow test environment and submit an email. By contrast, a real remediation request routed to test ticketing still changes the account. These distinct modes support integration testing without conflating ticket destination with execution mode.

## Security architecture

Security controls span analyst access, service-to-service communication, identity correlation, and privileged workflow execution.

### Identity and access boundaries

Microsoft Entra ID authenticates analysts through App Service Authentication before requests reach FastAPI. Deployment evidence records an allowed-security-group restriction and group-claim configuration. Group authorization is enforced by the platform; it is separate from the application's account-action checks.

The application uses managed identities for Graph and APIM access. APIM validates the caller's Entra token, audience, and allowed identity, requires the relevant product subscription, and restricts access to approved products. It establishes its own authenticated connection to the Function App using a backend identity token and function authorization. This separates caller authorization from backend access and keeps downstream credentials out of the browser.

Key Vault supplies credentials for integrations that use service secrets. Automated mail uses a dedicated managed identity, separating notification access from other integration credentials.

### Identity integrity and action safeguards

Before account mutation, the Function App resolves a canonical username through the authoritative identity service and requires exactly one corresponding Graph user with a matching directory account name. Missing, ambiguous, or conflicting identities stop the operation. The validated username is reused for account changes and ticket creation, reducing the risk of acting on different identities across systems.

VIP controls are specific to each workflow: the analyst application rechecks classification server-side, while automation evaluates protected-account policy before remediation. These checks complement platform access control rather than replacing it.

Account-action requests also require a matching CSRF cookie and request header. The cookie is secure, HTTP-only, and same-site restricted. Server validation constrains supported actions, destinations, and input values. Shared HTTP integration code bounds response sizes and timeouts and refuses redirects that could forward credentials to another destination.

### Failure handling and operational visibility

| Control | Operational purpose |
| --- | --- |
| Credential redaction | Hides bearer tokens and subscription keys in displayed request details; removes URL query strings from diagnostic targets. |
| Structured identity and execution events | Records validation outcomes, integration stages, timing, and request correlation for troubleshooting. |
| Diagnostic IDs and source fingerprints | Connects failures to their execution context and identifies the endpoint source involved. |
| Partial-success reporting | Distinguishes completed identity changes from downstream ticketing or notification failures. |
| Account-state verification | Separates a successful action response from confirmation of the expected authoritative account status. |

The workflow reports distributed outcomes explicitly because an identity change cannot be treated as automatically rolled back when a later integration fails. Diagnostic payloads remain operational data even when credentials are redacted.

## CI/CD and testing

The web application and Function App are maintained in separate repositories and deployed through **Azure DevOps using Azure Pipelines**. Modular Python separates request orchestration, enterprise service clients, identity validation, and telemetry. Shared business logic keeps interactive and automated account operations aligned. The web app groups its routes and build metadata in an `app/` package, with dedicated service adapters, templates, and static assets. A small root entry point preserves the existing ASGI startup command.

| Pipeline | Validation and delivery |
| --- | --- |
| Web application | Runs a reusable security-scanning template, Python unit tests, and JavaScript interface-control checks; packages committed source with build metadata and deploys a ZIP to App Service. |
| Function App | Runs mocked unit tests with network sockets disabled, publishes test results and coverage, packages committed source, and performs a remote-build deployment. |
| Deployment gates | Requires successful unit tests and packaging on the configured release branch; security scans currently run in advisory mode. |
| Version tracking | Associates the web build with its commit and build record; exposes process startup information and function endpoint source fingerprints for operational correlation. |

The web pipeline adds four security checks before application testing:

| Check | Coverage |
| --- | --- |
| Gitleaks | Secret detection across Git history, with findings redacted |
| Semgrep | Static analysis using its default ruleset |
| Checkov | Infrastructure and configuration scanning |
| pip-audit | Known vulnerabilities in declared Python dependencies |

The shared scan template supports enforcement, but its current invocation uses the advisory default: scan failures are reported without blocking deployment. This adds security visibility alongside the existing functional test gates.

Tests cover identity handling, account actions, protected-account controls, response decisions, failure paths, interface behavior, and build metadata. External integrations are mocked so automated checks do not modify real accounts or create production tickets.

The refreshed public web-app snapshot passes **16 Python tests** and the JavaScript interface checks. The Function App snapshot previously passed **13 Python tests**. Detailed validation scope and reproduction instructions are in the technical reference.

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
    services/              APIM and Microsoft Graph clients
    templates/             Analyst interface
    static/                Stylesheets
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

Organization-specific names, identities, destinations, and resource identifiers are replaced with generic examples. Credentials, tenant configuration, and sensitive production response criteria are omitted from this documentation. Screenshots retain their supplied redactions. The existing [MIT license and attribution](LICENSE) are preserved.
