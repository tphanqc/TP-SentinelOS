# TP-SentinelOS

### Open-Source Autonomous Security Intelligence Platform

**Governed intelligence. Autonomous security. Verified response.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Docs: CC BY 4.0](https://img.shields.io/badge/Docs-CC_BY_4.0-lightgrey.svg)](https://creativecommons.org/licenses/by/4.0/)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](#technology-stack)
[![UI: Next.js + TypeScript](https://img.shields.io/badge/Console-Next.js_%2B_TypeScript-000000.svg)](#technology-stack)
[![Policy: OPA / Rego](https://img.shields.io/badge/Governance-OPA_%2F_Rego-7D9199.svg)](#agenttrust-security--governance-engine)
[![Status: Active Development](https://img.shields.io/badge/Status-Active_Development_(Pre--v0.1)-amber.svg)](#roadmap)

---

**TP-SentinelOS** is an open-source, modular, multi-agent AI security platform designed to discover threats, investigate incidents, correlate multi-domain intelligence, assess risk, and execute **human-governed, verified security responses**.

Rather than replacing existing security tools—or allowing unconstrained autonomous agents to mutate production infrastructure—TP-SentinelOS connects SIEM, EDR, NDR, Threat Intelligence, IAM, Network, and Cloud platforms through specialized AI agents governed by deterministic policy controls.

> [!IMPORTANT]
> **Foundational Architectural Principle**  
> *An agent can propose an action, but it cannot authorize itself to perform that action.*  
> In TP-SentinelOS, the **Security Governance Plane (`AgentTrust`)** intercepts every privileged tool execution path and remains strictly independent of the **Agent Orchestration Plane**, regardless of which LLM provider, agent, or plugin is installed.

---

## Table of Contents

- [Why TP-SentinelOS?](#why-tp-sentinelos)
- [Signature Capabilities](#signature-capabilities)
- [System Architecture](#system-architecture)
- [Hierarchical Multi-Agent Operations](#hierarchical-multi-agent-operations)
- [AgentTrust: Security & Governance Engine](#agenttrust-security--governance-engine)
- [Skills Ecosystem & MCP Security Gateway](#skills-ecosystem--mcp-security-gateway)
- [Memory & Security Knowledge Graph](#memory--security-knowledge-graph)
- [End-to-End Investigation & Response Flow](#end-to-end-investigation--response-flow)
- [Technology Stack](#technology-stack)
- [Repository Layout](#repository-layout)
- [Roadmap](#roadmap)
- [Security & Quality Standards](#security--quality-standards)
- [Community & Contributing](#community--contributing)
- [License](#license)

---

## Why TP-SentinelOS?

Security operations teams face two simultaneous challenges:
1. **Alert & Tool Fragmentation**: High-signal evidence is scattered across IDS/NDR flows, endpoint telemetry, identity logs, firewall configs, and external threat feeds.
2. **Ungoverned Agentic Risk**: General-purpose AI agent frameworks lack cryptographic agent identity, scoped tool authorization, prompt-injection boundaries, blast-radius scoring, anti-replay approvals, and deterministic post-action verification.

**TP-SentinelOS** bridges this gap with a self-hosted, model-agnostic platform built around eight core objectives:
- **Modular Open-Source Architecture** connecting existing security stacks rather than reinventing point tools.
- **Model-Agnostic Orchestration** across cloud and local LLMs with outbound data-sensitivity governance.
- **Security-First Tool Authorization** via an independent `AgentTrust` policy and risk engine.
- **First-Class MCP Security Gateway** protecting Model Context Protocol integrations against injection, schema tampering, and secret leakage.
- **Signed, Sandboxed Security Skills** with strict permission declarations and automated evaluation suites.
- **Shared Memory & Security Knowledge Graph** so agents reason over connected attack paths instead of isolated indicators.
- **Human-Governed & Verified Remediation** with state snapshots, digital-twin validation, and automated rollback.
- **Controlled Continuous Improvement** driven by quantitative benchmarks and human-approved releases.

---

## Signature Capabilities

| Capability | How TP-SentinelOS Differentiates |
| :--- | :--- |
| **AgentTrust Governance** | Every agent operates under a unique cryptographic identity, task-scoped permissions, OPA/Rego policy checks, deterministic risk scoring, and a hash-chained audit ledger. |
| **MCP Security Gateway** | Dedicated security proxy for MCP servers providing trust verification, scoped token delegation, input/output inspection, prompt-injection defense, and PII/secret redaction. |
| **Evidence-Backed Multi-Agent Investigation** | Hierarchical Control, Specialist, and Execution agents collaborate through typed contracts and separate verified facts (with SHA-256 evidence references) from unverified hypotheses. |
| **Security Knowledge Graph** | Multi-hop graph intelligence linking IPs, domains, users, devices, processes, network segments, vulnerabilities, threat campaigns, incidents, and infrastructure dependencies. |
| **Digital Twin & Agent Evolution** | Remediations are pre-validated in a sandbox/digital twin and verified post-execution, while agent routing and strategies evolve only through regression-tested, maintainer-approved releases. |

---

## System Architecture

TP-SentinelOS is organized into **eight major subsystems** with a strict boundary keeping `4. Security Governance & Trust` independent of `1. Agent Orchestration & Intelligence`:

```text
+----------------------------------------------------------+
|                  TP-SENTINELOS CONSOLE                   |
| Dashboard | Incidents | Threat Graph | Agent Studio      |
| Approval Center | Policy Center | Observability          |
+----------------------------------------------------------+
                           |
+----------------------------------------------------------+
|             1. AGENT ORCHESTRATION & INTELLIGENCE        |
|                                                          |
| Supervisor | Planner | Investigator | Specialist Agents  |
| Durable Workflow Engine | Agent Registry | Shared Memory |
+----------------------------------------------------------+
                           |
+---------------------------+------------------------------+
|                           |                              |
| 2. SECURITY INTELLIGENCE  | 3. SKILLS & INTEGRATIONS     |
|                           |                              |
| Threat Intelligence       | MCP Security Gateway         |
| RAG & Knowledge Graph     | SIEM / EDR / NDR             |
| Correlation Engine        | IAM / Firewall / APIs        |
| Risk Analysis             | Network / Cloud Tools        |
+---------------------------+------------------------------+
                           |
+----------------------------------------------------------+
|              4. SECURITY GOVERNANCE & TRUST              |
|                                                          |
| Agent Identity | Authorization | OPA Policy Enforcement  |
| Risk Scoring | Human Approval | Audit Trail | Secrets    |
+----------------------------------------------------------+
                           |
+---------------------------+------------------------------+
|                           |                              |
| 5. EXECUTION ENGINE       | 6. SIMULATION ENGINE         |
|                           |                              |
| Trust-Gated Executor      | Isolated Sandbox             |
| Response Playbooks        | Attack Simulation            |
| Snapshots & Rollback      | Security Digital Twin        |
| Outcome Verification      | Pre-Change Validation        |
+---------------------------+------------------------------+
                           |
+----------------------------------------------------------+
|                7. DATA & OBSERVABILITY                   |
|                                                          |
| Event Bus | Security Events | Logs | Metrics | Traces    |
| Evidence Store | Asset Inventory | Configuration         |
+----------------------------------------------------------+
                           |
+----------------------------------------------------------+
|             8. EVALUATION & SELF-IMPROVEMENT             |
|                                                          |
| Agent Evaluation | Feedback | Golden Benchmarking        |
| Strategy Optimization | Adversarial Regression Testing   |
+----------------------------------------------------------+
```

### Core Platform Modules

| Module | Responsibility | Priority Tier |
| :--- | :--- | :---: |
| **TP-SentinelOS Core** | Runtime, durable workflow lifecycle, typed configuration | `P0` |
| **Agent Runtime** | Hierarchical agent execution, model routing, context budgets | `P0` |
| **Trust Engine (`AgentTrust`)** | Cryptographic identity, permissions, OPA policy & risk enforcement | `P0` |
| **Skill Registry** | Signed, discoverable, sandboxed security capabilities | `P0` |
| **Integration Hub** | MCP Security Gateway & external SIEM/NDR/EDR/TI connectors | `P0` |
| **Intelligence Engine** | Multi-agent correlation, governed RAG, Security Knowledge Graph | `P1` |
| **Response Engine** | Playbooks, snapshots, trust-gated remediation, rollback, verification | `P1` |
| **TP-SentinelOS Console** | SOC dashboard, incident timeline, threat graph, approval & policy UI | `P1` |
| **Simulation Engine** | Attack scenario simulator, sandbox, and Security Digital Twin | `P2` |
| **Learning Engine** | Quantitative evaluation, benchmarks, and governed optimization | `P2` |

---

## Hierarchical Multi-Agent Operations

TP-SentinelOS enforces a **hierarchical multi-agent architecture** rather than unrestricted peer-to-peer agent messaging:

1. **Control Agents**
   - **Supervisor Agent**: Coordinates investigation lifecycles, budgets, and cross-agent handoffs.
   - **Planning Agent**: Decomposes complex incidents into parallel investigation DAGs and response plans.
   - **Policy Agent**: Queries deterministic policy services in advisory pre-check mode.
   - **Verification Agent**: Independently validates post-execution security outcomes and triggers rollback on failure.
2. **Domain Specialist Agents**
   - **SOC Analyst**, **Threat Intelligence**, **Network Security**, **Endpoint Security**, **Identity Security**, **Cloud Security**, **Vulnerability Analyst**, and **Forensics / Incident Investigator** agents.
3. **Execution Agents** *(Strictly Non-Self-Authorizing)*
   - **Firewall Response**, **Endpoint Containment**, **Identity Remediation**, **Network Configuration**, and **Cloud Remediation** agents. Every execution agent action requires an explicit cryptographic grant from `AgentTrust`.

### Structured Investigation Findings

Every specialist and investigator agent returns strictly validated findings containing:
- **Observed Facts** *(grounded directly in telemetry)*
- **Evidence References** *(content-addressed SHA-256 digests in the Evidence Store)*
- **Inferred Conclusions**
- **Confidence Levels**
- **Unverified Hypotheses** *(explicitly separated from confirmed facts)*
- **Recommended Actions**

---

## AgentTrust: Security & Governance Engine

`AgentTrust` ensures agents never exceed their assigned authority, even under prompt injection or compromised model responses.

### Quantitative Risk-Based Authorization

Alongside role- and context-bound OPA/Rego policies, every proposed action is scored deterministically from `0` to `100` across five dimensions:

```text
R = 0.30 * Impact (I)
  + 0.25 * Blast_Radius (B)
  + 0.20 * Sensitivity (S)
  + 0.15 * Uncertainty (U)
  + 0.10 * Contextual_Risk (C)
```

| Composite Risk Score (`R`) | Deterministic Enforcement Policy |
| :---: | :--- |
| **0 – 19** | Allow under policy |
| **20 – 39** | Allow with enhanced audit logging |
| **40 – 59** | Require additional validation (e.g., Digital Twin pre-check) |
| **60 – 79** | Require explicit human-in-the-loop approval (single-use anti-replay grant) |
| **80 – 100** | Deny by default |

> [!CAUTION]
> **Hard-Denied Prohibited Actions**: Certain destructive or high-hazard actions—such as credential export, disabling firewalls globally, tampering with audit logs, or self-modifying security policies—are **unconditionally denied** by deterministic code regardless of calculated risk score or LLM context.

---

## Skills Ecosystem & MCP Security Gateway

### Reusable Signed Security Skills

Capabilities are packaged as declarative, cryptographically signed **Security Skills** spanning **Threat Intelligence**, **Network Security**, **Endpoint Security**, **Identity Security**, **Investigation**, and **Incident Response**. Skills run in isolated sandboxes and **cannot grant themselves additional permissions**.

```yaml
name: network_flow_analysis
version: 1.0.0
category: network_security

description: >
  Analyze network flow records to identify
  suspicious communication patterns.

inputs:
  - source_ip
  - destination_ip
  - time_range

outputs:
  - findings
  - evidence
  - confidence
  - recommendations

permissions:
  - network.flow.read

execution:
  mode: read_only
  timeout: 30s

security:
  risk_level: low
  requires_approval: false

evaluation:
  required: true
  test_suite: network_flow_tests
```

### MCP Security Gateway

Model Context Protocol (MCP) integrations are treated as untrusted boundaries governed by a first-class **MCP Security Gateway** featuring:
- MCP server registration, TLS/fingerprint verification, and tool schema pinning (preventing tool rug-pulls).
- Scoped agent identity, token audience verification, and privilege-narrowing delegation checks.
- Outbound argument validation and inbound prompt-injection / untrusted-content sanitization.
- Secret and PII detection before tool outputs enter model context.
- End-to-end OpenTelemetry tracing and tamper-evident audit logging.

---

## Memory & Security Knowledge Graph

Agents share structured context across **Working Memory** (active investigation blackboard), **Episodic Memory** (historical investigations and verified outcomes), and **Long-Term Knowledge** (runbooks, policies, and asset topology via `pgvector` RAG).

Rather than investigating isolated indicators, TP-SentinelOS correlates relationships in a **Security Knowledge Graph**:

```mermaid
graph TD
    A["Suspicious IP"] -->|Communicates with| B["Internal Server"]
    B -->|Runs| C["Process"]
    C -->|Executed by| D["User"]
    B -->|Connected to| E["Network Segment"]
    A -->|Associated with| F["Threat Campaign"]
    D -->|Has access to| G["Sensitive System"]
    E -->|Protected by| H["Firewall"]
```

---

## End-to-End Investigation & Response Flow

TP-SentinelOS targets the full operational lifecycle: **Detect → Investigate → Correlate → Assess → Recommend → Approve → Verify**.

```mermaid
flowchart TD
    A["Security Alert (Suricata / Wazuh / Zeek)"] --> B["Supervisor Agent"]
    B --> C["Investigation Planner"]

    C --> D["Network Security Agent"]
    C --> E["Threat Intelligence Agent"]
    C --> F["Endpoint Security Agent"]

    D --> G["Evidence Correlation & Knowledge Graph"]
    E --> G
    F --> G

    G --> H["Deterministic Risk Assessment"]
    H --> I["Response Planner"]
    I --> J{"AgentTrust Engine"}

    J -->|Approval Required| K["Human Approval (Single-Use Grant)"]
    J -->|Authorized| L["Execution Engine"]
    J -->|Denied| M["Block & Audit Action"]

    K --> L
    L --> N["Verification Agent"]
    N --> O["Traceable Incident Report"]
    N --> P["Evaluation & Learning Engine"]
```

### Initial Integrations (`v0.1` Target)
- **Wazuh** — Host security alerts and endpoint telemetry
- **Suricata** — Network intrusion detection (EVE JSON)
- **Zeek** — Network flow, DNS, HTTP, and TLS metadata analysis
- **OpenSearch** — Centralized security log analytics
- **OpenCTI** — Threat intelligence, IOCs, CVEs, and campaign enrichment
- **Simulated Stateful Firewall** — Safe lab containment, traffic verification, and snapshot rollback
- **Cisco / Juniper Discovery** — Strictly read-only network configuration, ACL, and routing discovery

---

## Technology Stack

| Layer | Technology |
| :--- | :--- |
| **Backend & Agent Runtime** | Python 3.12+, FastAPI, Pydantic v2, Custom Durable Workflow State Machine |
| **Model Abstraction** | Multi-provider router (OpenAI, Anthropic, Google, Local Ollama/vLLM) + Outbound Data Egress Guard |
| **Tool & Telemetry Protocols** | Model Context Protocol (MCP), REST, gRPC |
| **Policy, Identity & Secrets** | Open Policy Agent (OPA / Rego), OAuth 2.1 / Ed25519 Scoped Tokens, HashiCorp Vault / Cloud Secrets |
| **Storage, Vector & Graph** | PostgreSQL, `pgvector`, Apache AGE (Graph Intelligence), Redis, S3-Compatible Evidence Store |
| **Event Streaming & Search** | NATS JetStream, OpenSearch |
| **Console Frontend** | Next.js, React, TypeScript, Tailwind CSS |
| **Observability & Deployment** | OpenTelemetry, Prometheus, Grafana, Docker Compose, Kubernetes |
| **Testing & Assurance** | Pytest, Vitest, Golden Benchmarks, OWASP/STRIDE Adversarial Evaluation Suites |

---

## Repository Layout

```text
TP-SentinelOS/
├── core/            # Runtime lifecycle, durable orchestration, event bus, model router, agent registry
├── security/        # AgentTrust: identity, trust-engine, OPA policy-engine, risk-engine, approval, audit
├── agents/          # Hierarchical Control, Domain Specialist, and Execution agents
├── skills/          # Signed security skill packages & sandboxed skill framework
├── integrations/    # MCP Security Gateway, Wazuh, Suricata, Zeek, OpenSearch, OpenCTI, Firewalls
├── intelligence/    # Working/Episodic/Long-Term memory, pgvector RAG, Knowledge Graph, Correlation
├── execution/       # Trust-gated tool executor, declarative playbooks, state snapshots/rollback, verification
├── learning/        # Evaluation metrics, golden benchmarks, feedback capture, governed optimization
├── simulation/      # Lab sandbox, Security Digital Twin, multi-stage attack scenario generators
├── ui/              # TP-SentinelOS Console (Dashboard, Incident Center, Threat Graph, Policy & Agent Studio)
├── deployments/     # Hardened Docker Quick-Start & Kubernetes manifests with plane-isolating NetworkPolicies
├── tests/           # Unit, integration, architecture-isolation, chaos, and adversarial security test suites
├── docs/            # Specifications, threat models, operator guides, and contributor playbooks
└── examples/        # End-to-end MVP lab showcase & custom Agent / Skill / Connector SDK examples
```

---

## Roadmap

TP-SentinelOS follows a structured six-phase engineering progression from foundational governance to a full community ecosystem:

| Phase | Focus | Key Deliverables |
| :--- | :--- | :--- |
| **Phase 1: Foundation** | Core & Basic Policies | Specifications, durable runtime, model router, registries, MCP gateway foundation |
| **Phase 2: Intelligence** | Multi-Source Context | Wazuh/Suricata/Zeek/OpenCTI connectors, 3-tier memory, RAG, Knowledge Graph, correlation |
| **Phase 3: Trust** | Full Governance Plane | Scoped cryptographic identities, OPA permission matrices, 5D risk engine, anti-replay approvals, hash-chained audit |
| **Phase 4: Execution** | Verified Remediation | Response planner, playbooks, sandbox/digital twin validation, snapshot rollback, **v0.1 MVP Showcase** |
| **Phase 5: Ecosystem** | Developer Extensibility | TP-SentinelOS Console UI, Agent SDK, Skill SDK & signing CLI, Integration SDK, Policy Library |
| **Phase 6: Release** | Hardening & `v1.0` | OWASP/STRIDE adversarial suites, Kubernetes hardening, CycloneDX SBOM, benchmarks & `v1.0` release |

---

## Security & Quality Standards

TP-SentinelOS is engineered with **security-by-design** principles aligned with industry frameworks:

- **AI & Agentic Security**: OWASP Top 10 for LLM and Agentic Applications
- **AI Governance**: NIST AI Risk Management Framework (AI RMF)
- **Application Security & Threat Modeling**: OWASP ASVS & STRIDE
- **Identity & Policy**: Scoped OAuth 2.1 / Ed25519 credentials & deterministic OPA / Rego policies
- **Supply Chain Integrity**: CycloneDX SBOM generation and cryptographically signed skill/release artifacts

Continuous adversarial testing validates defenses against indirect RAG prompt injection, malicious MCP server responses, tool argument manipulation, privilege escalation, cross-agent confused-deputy attacks, credential leakage, malicious skill packages, replay of previously approved actions, and compromised model-provider outputs.

---

## Community & Contributing

TP-SentinelOS is built to support five open-source contributor communities:
1. **Agent Developers** — Build specialized investigation and domain security agents via the Agent SDK.
2. **Skill Developers** — Author, test, and sign reusable security skills for the Skills Marketplace.
3. **Integration Developers** — Connect SIEM, EDR, NDR, IAM, cloud, and network platforms.
4. **Policy Developers** — Contribute reusable OPA/Rego zero-trust and compliance policy packs.
5. **Security Researchers** — Expand adversarial red-team benchmarks, attack simulations, and threat detections.

> [!NOTE]
> TP-SentinelOS is currently in active foundational engineering toward the **v0.1 MVP (`AI Security Investigation & AgentTrust Gateway`)**. Architecture specifications, SDKs, `CONTRIBUTING.md`, and the one-command Docker Quick-Start are landing iteratively across Phases 1–6. Issues and architectural discussions are welcome!

---

## License

- **Core Platform, SDKs, Agents, Skills & Examples**: Licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0).
- **Documentation**: Licensed under [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/).

The core `AgentTrust` security governance engine, deterministic policy enforcement, and audit capabilities will permanently remain open source.
