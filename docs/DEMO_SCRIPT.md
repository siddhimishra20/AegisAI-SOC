# AegisAI-SOC — Live Demonstration Script (THA-3)

## Setup Before Recording / Presenting
1. Backend running: `.venv/bin/uvicorn dashboard.backend.main:app --host 127.0.0.1 --port 8001`
2. Frontend running: `cd dashboard/frontend && npm run dev`
3. Open `http://localhost:5174/` in your browser (drag any panel border to adjust layout).

---

## 4-Step Live Demo Flow

### Step 1: Requirement Understanding (Incomplete Input)
- Click **▶ Run Demo 1** (or type `block it` and click **Send**).
- **What to point out**: Instead of guessing or crashing, the **Triage & Planner Agent** detects missing target/threshold info and asks a targeted follow-up question.

### Step 2: Multi-Agent Collaboration + RAG + HITL Approval
- Click **▶ Run Demo 2** (injects `port_scan` T1046 from `10.0.1.10` and runs the 3-agent pipeline).
- **What to point out**:
  - **Dynamic Execution Plan** shows all 5 steps and which agent owns each step.
  - **RAG Sources** shows cited `[mitre_attack_playbooks.md#...]` and `[nist_zero_trust_policy.md#...]` pills.
  - **Agent Collaboration Trace** shows Triage → Forensics → Response handoffs.
  - **Human-in-the-Loop Gate** pauses before blocking `10.0.1.10`.
- Click **Approve** → `10.0.1.10` turns red (isolated) on the **Zero-Trust Architecture Map**, Trust Score drops to `0%`, and a Markdown incident report is saved in `reports/`.

### Step 3: Conflicting ML Signals & Operator Modification
- Click **▶ Run Demo 3** (injects `conflicting_signal` on `victim-user` `10.0.5.10`: GNN `0.82` vs. CNN `0.12`).
- **What to point out**: `calculate_composite_risk` flags `conflict_detected=True`, and the Response Agent refuses to auto-block an internal workstation silently—pausing for HITL.
- Click **Downgrade to Watch** → `10.0.5.10` is placed under `WATCH` (trust reduced to `70%`) without disrupting the user node.

### Step 4: Tool Failure Adaptation
- Toggle **PEP Failure: OFF** → **PEP Failure: ON**.
- Click **+ Port Scan (T1046)**, click `Ask: "Investigate suspicious activity..."`, then click **Approve**.
- **What to point out**: `pep_firewall_control` fails with a simulated 503 error; the **Response & Compliance Agent** catches the error, marks step 5 `ADAPTED`, automatically re-plans to a fallback `watch` + escalation report, and logs `REPLAN_ON_TOOL_FAILURE`.

