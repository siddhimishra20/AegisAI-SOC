"""Evaluation suite for AegisAI-SOC covering all THA-3 agentic requirements."""

import os
import sys
import pytest
from fastapi.testclient import TestClient

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from agent.graph import action_executor_agent, get_soc_graph
from agent.simulator import get_simulator
from dashboard.backend.main import app


@pytest.fixture(autouse=True)
def clean_soc():
    sim = get_simulator()
    sim.reset()
    yield sim
    sim.reset()


def test_1_incomplete_ambiguous_input():
    """Requirement 1: System detects missing/ambiguous info and asks follow-up questions."""
    graph = get_soc_graph()
    res = graph.invoke({"session_id": "t1", "user_input": "block it", "agent_trace": []})
    assert res["clarification_needed"] is True
    assert "Which IP address or node" in res["clarification_question"]
    assert res["agent_trace"][0]["action"] == "ASK_CLARIFICATION"


def test_2_multi_agent_rag_and_hitl_approval():
    """Requirements 2, 3, 4, 5, 6: Port scan -> 3 agents + RAG citations + HITL approve -> block."""
    sim = get_simulator()
    sim.inject_scenario("port_scan")
    graph = get_soc_graph()

    paused = graph.invoke(
        {
            "session_id": "t2",
            "user_input": "Investigate suspicious traffic from 10.0.1.10 and contain if high risk",
            "agent_trace": [],
        }
    )
    assert paused["clarification_needed"] is False
    assert paused["hitl_required"] is True
    assert paused["hitl_status"] == "pending"
    assert paused["proposed_action"]["action"] == "block"
    assert any("mitre_attack_playbooks.md" in c for c in paused["rag_citations"])

    resumed = action_executor_agent({**paused, "hitl_status": "approved", "hitl_feedback": "Approved by SOC Lead"})
    assert resumed["execution_result"]["status"] == "success"
    assert "10.0.1.10" in sim.blocked_ips
    assert sim.trust.get_score("10.0.1.10") == 0.0
    assert os.path.exists(resumed["report_path"])


def test_3_changing_requirements_hitl_modify():
    """Requirements 5 & 6: Operator modifies HITL decision from block to watch."""
    sim = get_simulator()
    sim.inject_scenario("lateral_movement")
    graph = get_soc_graph()

    paused = graph.invoke(
        {"session_id": "t3", "user_input": "Investigate victim-user 10.0.5.10", "agent_trace": []}
    )
    assert paused["hitl_required"] is True
    assert paused["proposed_action"]["ip"] == "10.0.5.10"

    modified = action_executor_agent({**paused, "hitl_status": "modified", "hitl_feedback": "downgrade to watch"})
    assert modified["proposed_action"]["action"] == "watch"
    assert "10.0.5.10" not in sim.blocked_ips
    assert "10.0.5.10" in sim.watched_ips


def test_4_tool_failure_adaptation():
    """Requirement 7: PEP tool fails -> agent dynamically re-plans to fallback watch + report."""
    sim = get_simulator()
    sim.inject_scenario("port_scan")
    sim.simulate_pep_failure = True
    graph = get_soc_graph()

    paused = graph.invoke(
        {"session_id": "t4", "user_input": "Investigate 10.0.1.10 and block if critical", "agent_trace": []}
    )
    adapted = action_executor_agent({**paused, "hitl_status": "approved"})
    assert adapted["execution_result"]["status"] == "adapted"
    assert adapted["plan"][4]["status"] == "adapted"
    assert any(t["action"] == "REPLAN_ON_TOOL_FAILURE" for t in adapted["agent_trace"])
    assert "10.0.1.10" in sim.watched_ips


def test_5_conflicting_ml_signals():
    """Requirement 7: Conflicting GNN (0.82) vs CNN (0.12) triggers conflict flag and HITL."""
    sim = get_simulator()
    sim.inject_scenario("conflicting_signal")
    graph = get_soc_graph()

    res = graph.invoke(
        {"session_id": "t5", "user_input": "Investigate 10.0.5.10", "agent_trace": []}
    )
    assert res["risk_assessment"]["conflict_detected"] is True
    assert res["hitl_required"] is True
    assert res["hitl_status"] == "pending"


def test_6_benign_baseline():
    """Baseline: Authorized health polling -> ignore without HITL."""
    sim = get_simulator()
    sim.inject_scenario("benign_health")
    graph = get_soc_graph()

    res = graph.invoke(
        {"session_id": "t6", "user_input": "Check 10.0.5.10", "agent_trace": []}
    )
    assert res["hitl_required"] is False
    assert res["proposed_action"]["action"] == "ignore"


def test_7_fastapi_end_to_end():
    """API Integration: Inject scenario -> /api/agent/chat -> /api/agent/hitl -> /api/reset."""
    client = TestClient(app)
    assert client.get("/api/health").status_code == 200

    inj = client.post("/api/scenarios/inject", json={"scenario_key": "ssh_probing"})
    assert inj.status_code == 200

    chat = client.post("/api/agent/chat", json={"message": "Investigate 10.0.1.10"})
    assert chat.status_code == 200
    data = chat.json()
    assert data["hitl_required"] is True

    hitl = client.post(
        "/api/agent/hitl",
        json={"session_id": data["session_id"], "decision": "approved", "feedback": "Block confirmed"},
    )
    assert hitl.status_code == 200
    assert "10.0.1.10" in hitl.json()["execution_result"]["blocked_ips"]

    rst = client.post("/api/reset")
    assert rst.status_code == 200

