# AegisAI-SOC: Multi-Agent Zero-Trust Security Operations Center
**THA 3 – LLM: Design and Development of an Agentic AI Application**
- **Author:** Siddhi Mishra (`2023A7PS0020U`)
- **Live Deployment:** https://aegisai-soc.onrender.com/
- **GitHub Repository:** https://github.com/siddhimishra20/AegisAI-SOC

---

## 1. Problem Statement & Motivation
Security Operations Centers (SOCs) face overwhelming alert fatigue and fast-moving east-west lateral attacks. Conventional rule engines and simple chatbots fail because they cannot:
1. Clarify ambiguous analyst instructions before taking destructive network actions.
2. Correlate multi-modal ML anomaly scores with organizational Zero-Trust policies and MITRE ATT&CK playbooks.
3. Dynamically re-plan when a firewall enforcement endpoint fails or when ML signals conflict.
4. Enforce **Human-in-the-Loop (HITL)** governance before isolating critical internal hosts.

**Intended Users**: SOC Analysts, Incident Responders, and Network Security Engineers.

---

## 2. System Architecture

```mermaid
flowchart LR
    U[SOC Operator UI] -->|Natural Language| T[1. Triage & Planner Agent]
    T -->|Ambiguous| U
    T -->|5-Step Plan| F[2. Threat Intel & Forensics Agent]
    F <-->|Tool| TEL[query_network_telemetry]
    F <-->|Tool| RAG[rag_search_playbooks]
    F <-->|Tool| RISK[calculate_composite_risk]
    F -->|Evidence + Citations| R[3. Response & Compliance Agent]
    R -->|High Impact / Conflict| HITL{Human-in-the-Loop Gate}
    HITL -->|Approve / Modify / Reject| E[4. Action Executor & Adaptation]
    E <-->|Tool| PEP[pep_firewall_control]
    E <-->|Tool| REP[generate_incident_report]
```

### Multi-Agent Responsibilities
1. **Triage & Planner Agent (`triage_planner_agent`)**: Parses natural-language objectives, detects missing/ambiguous targets (`block it`), asks follow-up questions, and constructs a 5-step execution plan with explicit agent ownership.
2. **Threat Intel & Forensics Agent (`forensics_intel_agent`)**: Queries simulated GNN+CNN telemetry, retrieves cited MITRE ATT&CK and NIST Zero-Trust playbooks via RAG, and computes composite risk + signal conflict detection.
3. **Response & Compliance Agent (`response_compliance_agent` & `action_executor_agent`)**: Proposes containment (`block`, `watch`, `unblock`, `ignore`), enforces HITL pauses for high-consequence actions or conflicting signals, adapts on PEP tool failures by downgrading to `watch` + escalation report, and saves Markdown incident reports.

---

## 3. RAG Pipeline & Functional Tools
- **Knowledge Base (`kb/`)**: `mitre_attack_playbooks.md`, `nist_zero_trust_policy.md`, `network_topology_baseline.md`.
- **Retriever (`agent/rag.py`)**: Section-chunked TF-IDF + cosine similarity retriever returning ranked snippets with `[source#section]` citations.
- **5 Functional Tools (`agent/tools.py`)**:
  1. `query_network_telemetry`
  2. `rag_search_playbooks`
  3. `calculate_composite_risk`
  4. `pep_firewall_control`
  5. `generate_incident_report`

---

## 4. Why Agentic AI > Conventional Chatbot / Predefined Workflow
Unlike a static chatbot or fixed `if/elif` script (such as the original QannasAI rule engine), AegisAI-SOC:
- **Halts and asks** when instructions are underspecified.
- **Grounds decisions** in retrieved MITRE/NIST citations rather than parametric memory.
- **Adapts dynamically** at runtime when `pep_firewall_control` fails or when an operator modifies a HITL decision mid-flight.

---

## 5. Screenshots & Execution Traces

### 5.1 Zero-Trust Baseline Dashboard
![Zero-Trust Baseline Dashboard](screenshots/01_baseline_dashboard.jpg)

### 5.2 Port Scan (T1046) — RAG Citations & Human-in-the-Loop Gate
![HITL Approval Gate](screenshots/02_hitl_approval_gate.jpg)

### 5.3 Post-Approval — PEP Isolation (`DENY_ALL`) & Dynamic Plan Completion
![Attacker Isolated via PEP](screenshots/03_attacker_isolated_pep.jpg)

### 5.4 Conflicting ML Signals — Downgraded to `WATCHING` (70% Trust) & Agent Trace
![Conflicting Signals Watch](screenshots/04_conflicting_signals_watch.jpg)

---

## 6. Evaluation Summary
All 7 automated evaluation scenarios in `tests/test_agentic_scenarios.py` verify:
1. **Incomplete Input**: `"block it"` triggers clarification instead of guessing an IP.
2. **End-to-End Port Scan (T1046)**: 3 agents collaborate, cite `mitre_attack_playbooks.md`, pause for HITL, block `10.0.1.10`, and generate an incident report.
3. **Changing Requirements**: Operator downgrades `lateral_movement` containment from `block` to `watch` via HITL feedback.
4. **Tool Failure Adaptation**: Simulated PEP `503` error triggers automatic re-planning to `watch` + escalation report.
5. **Conflicting ML Signals**: GNN (`0.82`) vs. CNN (`0.12`) conflict triggers `conflict_detected=True` and mandatory HITL review.
6. **Benign Baseline**: Authorized health polling resolves to `ignore` without HITL friction.
7. **Full-Stack API**: FastAPI `/api/scenarios/inject` → `/api/agent/chat` → `/api/agent/hitl` → `/api/reset`.

---

## 7. Limitations & Future Work
- **Limitations**: Uses a standalone telemetry simulator and TF-IDF lexical retrieval; production deployment would connect to live Wazuh/Suricata streams and dense vector embeddings.
- **Future Work**: Re-enable Docker `nftables` PEP integration alongside the standalone simulator, and add multi-turn memory persistence across server restarts via SQLite LangGraph checkpointer.

