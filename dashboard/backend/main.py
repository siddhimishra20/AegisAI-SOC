"""AegisAI-SOC FastAPI Backend (Standalone Simulator + LangGraph Multi-Agent API)."""

import os
import sys
import uuid
from typing import Dict, List, Optional
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from agent.graph import SOCAgentState, action_executor_agent, get_soc_graph
from agent.simulator import SCENARIOS, get_simulator

app = FastAPI(title="AegisAI-SOC Backend", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory session store for HITL resume
SESSIONS: Dict[str, SOCAgentState] = {}
WS_CLIENTS: List[WebSocket] = []


async def broadcast_event(stage: str, data: dict) -> None:
    dead = []
    for ws in WS_CLIENTS:
        try:
            await ws.send_json({"stage": stage, "data": data})
        except Exception:
            dead.append(ws)
    for ws in dead:
        if ws in WS_CLIENTS:
            WS_CLIENTS.remove(ws)


class ChatRequest(BaseModel):
    message: str
    session_id: Optional[str] = None


class HITLRequest(BaseModel):
    session_id: str
    decision: str  # approved | modified | rejected
    feedback: str = ""


class ScenarioRequest(BaseModel):
    scenario_key: str


class FailureToggleRequest(BaseModel):
    enabled: bool


@app.get("/api/health")
async def health():
    return {"status": "ok", "service": "AegisAI-SOC"}


@app.get("/api/topology")
async def get_topology():
    return {
        "nodes": [
            {"id": "attacker", "ips": ["10.0.1.10"], "zones": ["untrusted"], "role": "External Threat Actor"},
            {"id": "pep", "ips": ["10.0.2.1"], "zones": ["enforcement"], "role": "Policy Enforcement Point (nftables)"},
            {"id": "victim-critical", "ips": ["10.0.4.10"], "zones": ["protected"], "role": "Critical DB & API"},
            {"id": "victim-user", "ips": ["10.0.5.10"], "zones": ["protected"], "role": "Internal Workstation"},
        ],
        "links": [
            {"source": "attacker", "target": "pep"},
            {"source": "pep", "target": "victim-critical"},
            {"source": "pep", "target": "victim-user"},
            {"source": "victim-user", "target": "victim-critical"},
        ],
    }


@app.get("/api/trust")
async def get_trust():
    sim = get_simulator()
    snap = sim.get_telemetry("all")
    return {"trust_scores": snap["trust_scores"]}


@app.get("/api/pep/rules")
async def get_pep_rules():
    sim = get_simulator()
    return {
        "blocked_ips": list(sim.blocked_ips),
        "watched_ips": list(sim.watched_ips),
        "simulate_pep_failure": sim.simulate_pep_failure,
    }


@app.get("/api/scenarios")
async def list_scenarios():
    return {"scenarios": {k: {"name": v["name"], "mitre": v["mitre"], "summary": v["summary"]} for k, v in SCENARIOS.items()}}


@app.post("/api/scenarios/inject")
async def inject_scenario(req: ScenarioRequest):
    sim = get_simulator()
    try:
        alert = sim.inject_scenario(req.scenario_key)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await broadcast_event("OBSERVE", {"message": f"Injected {alert['name']} ({alert['mitre']}) from {alert['source_ip']}."})
    await broadcast_event("ORIENT", {"ip": alert["source_ip"], "context": alert})
    return {"status": "injected", "alert": alert}


@app.post("/api/simulator/pep-failure")
async def toggle_pep_failure(req: FailureToggleRequest):
    sim = get_simulator()
    sim.simulate_pep_failure = req.enabled
    return {"simulate_pep_failure": sim.simulate_pep_failure}


@app.post("/api/agent/chat")
async def agent_chat(req: ChatRequest):
    session_id = req.session_id or str(uuid.uuid4())
    prev = SESSIONS.get(session_id)
    combined_input = req.message
    if prev and prev.get("clarification_needed") and prev.get("user_input"):
        combined_input = f"{prev['user_input']} (clarification: {req.message})"

    graph = get_soc_graph()
    initial_state: SOCAgentState = {
        "session_id": session_id,
        "user_input": combined_input,
        "agent_trace": [],
    }
    result = graph.invoke(initial_state)
    SESSIONS[session_id] = result

    for step in result.get("agent_trace", []):
        stage_map = {
            "ASK_CLARIFICATION": "OBSERVE",
            "PLAN_CREATED": "ORIENT",
            "EVIDENCE_CORRELATED": "ORIENT",
            "HITL_PAUSE": "DECIDE",
            "ACTION_PROPOSED": "DECIDE",
            "ACTION_EXECUTED": "ACT",
            "REPLAN_ON_TOOL_FAILURE": "REFLECT",
        }
        await broadcast_event(stage_map.get(step["action"], "ORIENT"), {"ip": result.get("proposed_action", {}).get("ip", "SOC"), "message": step["detail"], "decision": result.get("proposed_action", {})})

    return result


@app.post("/api/agent/hitl")
async def agent_hitl(req: HITLRequest):
    state = SESSIONS.get(req.session_id)
    if not state:
        raise HTTPException(status_code=404, detail="Session not found.")
    if req.decision not in ("approved", "modified", "rejected"):
        raise HTTPException(status_code=400, detail="decision must be approved, modified, or rejected.")

    updated_state: SOCAgentState = {
        **state,
        "hitl_status": req.decision,
        "hitl_feedback": req.feedback,
    }
    final_state = action_executor_agent(updated_state)
    SESSIONS[req.session_id] = final_state

    prop = final_state.get("proposed_action", {})
    await broadcast_event("ACT", {"ip": prop.get("ip"), "action": prop.get("action")})
    await broadcast_event("REFLECT", {"ip": prop.get("ip"), "new_trust_score": final_state.get("execution_result", {}).get("new_trust_score", 0.0)})
    return final_state


@app.post("/api/reset")
async def reset_soc():
    sim = get_simulator()
    sim.reset()
    SESSIONS.clear()
    await broadcast_event("OBSERVE", {"message": "SOC state reset to clean Zero-Trust baseline."})
    return {"status": "success", "message": "AegisAI-SOC Reset"}


@app.websocket("/api/agent-stream")
async def agent_stream(ws: WebSocket):
    await ws.accept()
    WS_CLIENTS.append(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        if ws in WS_CLIENTS:
            WS_CLIENTS.remove(ws)


FRONTEND_DIST = os.path.join(ROOT_DIR, "dashboard", "frontend", "dist")
if os.path.isdir(FRONTEND_DIST):
    app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="frontend")
