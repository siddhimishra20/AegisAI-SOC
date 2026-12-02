# AegisAI-SOC — Multi-Agent Zero-Trust Security Operations Center

**Live Demo:** https://aegisai-soc.onrender.com/

## Project Overview
**AegisAI-SOC** is an Agentic AI Zero-Trust Security Operations Center designed to solve alert fatigue, ambiguous operator commands, and rigid rule-based containment in modern enterprise networks. Built with **LangGraph** and **Groq (Llama 3.3 70B)**, it goes beyond a conventional chatbot by combining:
- **Requirement Understanding**: Detects incomplete or ambiguous requests (e.g., `"block it"`) and asks targeted follow-up questions while preserving context across turns.
- **Retrieval-Augmented Generation (RAG)**: Grounds every investigation in a TF-IDF knowledge base of **MITRE ATT&CK** playbooks and **NIST SP 800-207 / 800-61** Zero-Trust policies with `[source#section]` citations.
- **Multi-Agent Collaboration & Tool Calling**: Three specialized agents collaborate across 5 functional tools (`query_network_telemetry`, `rag_search_playbooks`, `calculate_composite_risk`, `pep_firewall_control`, `generate_incident_report`).
- **Dynamic Planning & Failure Adaptation**: Tracks a 5-step execution plan, flags conflicting GNN vs. CNN ML signals, and automatically re-plans to a `watch` fallback + escalation report if the PEP firewall tool fails.
- **Human-in-the-Loop (HITL) Governance**: Pauses before high-impact firewall actions (`block` / `unblock`) so analysts can **Approve**, **Downgrade to Watch**, or **Reject** with feedback.

---

## Architecture

1. **Triage & Planner Agent (`agent/graph.py`)**: Parses natural-language operator requests, detects ambiguous/incomplete commands to ask follow-up questions, and generates a 5-step dynamic plan.
2. **Threat Intel & Forensics Agent (`agent/graph.py`)**: Invokes `query_network_telemetry`, `rag_search_playbooks`, and `calculate_composite_risk` to correlate ML anomaly scores with cited MITRE/NIST playbooks and detect conflicting signals.
3. **Response & Compliance Agent (`agent/graph.py`)**: Enforces NIST Zero-Trust policies, pauses for **Human-in-the-Loop (HITL)** approval on high-impact firewall mutations (`block`/`unblock`) or signal conflicts, adapts if the PEP firewall tool fails, and generates Markdown incident reports.
4. **RAG Knowledge Base (`kb/` & `agent/rag.py`)**: Indexed MITRE ATT&CK playbooks, NIST SP 800-207/800-61 policies, and network baseline docs with `[source#section]` citations.
5. **Standalone Simulator (`agent/simulator.py`)**: Simulates 9 MITRE ATT&CK, conflicting-signal, and benign scenarios + virtual PEP `nftables` + SQLite `TrustStore` + simulated PEP failure mode.
6. **Dashboard (`dashboard/backend/` & `dashboard/frontend/`)**: FastAPI backend + React/Vite UI with live WebSocket trace, topology graph, multi-agent copilot chat, dynamic plan tracker, and HITL approval controls.

---

## Quick Start

### 1. Environment Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Add your GROQ_API_KEY to .env
```

### 2. Run the Evaluation Suite
```bash
.venv/bin/pytest -v
```

### 3. Start the Backend API (Terminal 1)
```bash
.venv/bin/uvicorn dashboard.backend.main:app --port 8001 --reload
```

### 4. Start the React Frontend (Terminal 2)
```bash
cd dashboard/frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser.

---

## Reproducing Key Demo Scenarios
1. **Ambiguous Input**: Click `Ask: "block it"` → Triage Agent asks for target IP/node and containment preference.
2. **Full Multi-Agent + RAG + HITL**: Click `+ Port Scan (T1046)`, then click `Ask: "Investigate suspicious activity..."` → Inspect the 5-step plan, RAG citations, and click **Approve** or **Downgrade to Watch**.
3. **Tool Failure Adaptation**: Toggle **Simulate PEP Failure: ON**, inject `+ Port Scan (T1046)`, investigate and click **Approve** → Response Agent catches the PEP error, re-plans to `watch`, and generates an escalation report in `reports/`.
4. **Conflicting ML Signals**: Click `+ Conflicting ML Signal` and investigate `10.0.5.10` → Composite risk tool flags GNN/CNN conflict and enforces HITL review.

---

## Screenshots

### 1. Zero-Trust Baseline Dashboard
![Zero-Trust Baseline Dashboard](docs/screenshots/01_baseline_dashboard.jpg)

### 2. Port Scan (T1046) — RAG Citations & Human-in-the-Loop Gate
![HITL Approval Gate](docs/screenshots/02_hitl_approval_gate.jpg)

### 3. Post-Approval — PEP Isolation (`DENY_ALL`) & Dynamic Plan Completion
![Attacker Isolated via PEP](docs/screenshots/03_attacker_isolated_pep.jpg)

### 4. Conflicting ML Signals — Downgraded to `WATCHING` (70% Trust) & Agent Trace
![Conflicting Signals Watch](docs/screenshots/04_conflicting_signals_watch.jpg)

