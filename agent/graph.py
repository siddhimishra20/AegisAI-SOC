"""LangGraph Multi-Agent Orchestration for AegisAI-SOC."""

import json
import re
import time
from typing import Any, Dict, List, Optional, TypedDict
from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.graph import END, StateGraph

from agent.llm_client import get_llm
from agent.tools import (
    calculate_composite_risk,
    generate_incident_report,
    pep_firewall_control,
    query_network_telemetry,
    rag_search_playbooks,
)


class SOCAgentState(TypedDict, total=False):
    session_id: str
    user_input: str
    messages: List[dict]
    clarification_needed: bool
    clarification_question: str
    plan: List[dict]
    target_query: str
    requested_action_override: Optional[str]
    telemetry_findings: dict
    rag_results: List[dict]
    rag_citations: List[str]
    risk_assessment: dict
    proposed_action: dict
    hitl_required: bool
    hitl_status: str  # none | pending | approved | modified | rejected
    hitl_feedback: str
    execution_result: dict
    report_path: str
    agent_trace: List[dict]
    final_response: str


def _trace(state: SOCAgentState, agent: str, action: str, detail: str) -> List[dict]:
    trace = list(state.get("agent_trace") or [])
    trace.append(
        {
            "timestamp": time.strftime("%H:%M:%S"),
            "agent": agent,
            "action": action,
            "detail": detail,
        }
    )
    return trace


def _extract_ip_or_node(text: str) -> Optional[str]:
    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    if ip_match:
        return ip_match.group(0)
    lower = text.lower()
    for node in ("attacker", "victim-critical", "victim-user", "protected-critical", "internal-user"):
        if node in lower:
            return node
    return None


def _detect_override(text: str) -> Optional[str]:
    lower = text.lower()
    if any(k in lower for k in ("just watch", "only watch", "downgrade to watch", "watch instead")):
        return "watch"
    if "unblock" in lower:
        return "unblock"
    if any(k in lower for k in ("ignore", "do not block", "don't block")):
        return "ignore"
    return None


def triage_planner_agent(state: SOCAgentState) -> SOCAgentState:
    """Agent 1: Understands user intent, asks follow-up questions if ambiguous, and builds a dynamic plan."""
    user_input = (state.get("user_input") or "").strip()
    lower = user_input.lower()
    target = _extract_ip_or_node(user_input)
    override = _detect_override(user_input)

    # Check telemetry to see if there are active alerts when user gives a vague command
    telemetry_raw = query_network_telemetry.invoke({"target": "all"})
    telemetry = json.loads(telemetry_raw)
    has_alerts = len(telemetry.get("alerts", [])) > 0

    ambiguous_phrases = ("fix it", "handle it", "check it", "block it", "do something", "investigate")
    is_vague = (
        len(user_input.split()) <= 3
        and target is None
        and (any(p in lower for p in ambiguous_phrases) or not has_alerts)
    )

    if is_vague:
        question = (
            "I need a bit more detail before creating an execution plan: "
            "Which IP address or node (`attacker` / `10.0.1.10`, `victim-user` / `10.0.5.10`, "
            "or `victim-critical` / `10.0.4.10`) should I investigate, and what containment threshold "
            "or action (investigate only, watch, or block) do you prefer?"
        )
        return {
            **state,
            "clarification_needed": True,
            "clarification_question": question,
            "final_response": question,
            "agent_trace": _trace(
                state,
                "Triage & Planner Agent",
                "ASK_CLARIFICATION",
                "Detected ambiguous/incomplete request; requesting target node and containment preference.",
            ),
        }

    plan = [
        {"id": 1, "step": f"Query network & ML telemetry for {target or 'all active nodes'}", "owner": "ForensicsAgent", "status": "in_progress"},
        {"id": 2, "step": "Retrieve MITRE ATT&CK & NIST Zero-Trust playbooks via RAG", "owner": "ForensicsAgent", "status": "pending"},
        {"id": 3, "step": "Compute composite Zero-Trust risk & check for signal conflicts", "owner": "ForensicsAgent", "status": "pending"},
        {"id": 4, "step": "Propose containment action & verify HITL policy compliance", "owner": "ResponseAgent", "status": "pending"},
        {"id": 5, "step": "Execute PEP firewall action & generate incident report", "owner": "ResponseAgent", "status": "pending"},
    ]

    llm = get_llm()
    plan_note = f"Created 5-step investigation plan for target='{target or 'all'}'"
    if override:
        plan_note += f" with operator constraint override='{override}'"
    if llm:
        try:
            resp = llm.invoke(
                [
                    SystemMessage(
                        content="You are the Triage & Planner Agent in AegisAI-SOC. Summarize the operator's objective and the 5-step plan in 1 concise sentence."
                    ),
                    HumanMessage(content=f"Operator request: {user_input}\nTarget: {target or 'all'}\nOverride: {override}"),
                ]
            )
            plan_note = resp.content.strip()
        except Exception:
            pass

    return {
        **state,
        "clarification_needed": False,
        "clarification_question": "",
        "target_query": target or "all",
        "requested_action_override": override,
        "plan": plan,
        "agent_trace": _trace(state, "Triage & Planner Agent", "PLAN_CREATED", plan_note),
    }


def forensics_intel_agent(state: SOCAgentState) -> SOCAgentState:
    """Agent 2: Queries telemetry, searches RAG playbooks, and computes composite risk."""
    target = state.get("target_query") or "all"
    plan = [dict(p) for p in (state.get("plan") or [])]

    # Step 1: Query telemetry
    telemetry = json.loads(query_network_telemetry.invoke({"target": target}))
    alerts = telemetry.get("alerts", [])
    latest_alert = alerts[-1] if alerts else None

    if len(plan) >= 1:
        plan[0]["status"] = "done"
    if len(plan) >= 2:
        plan[1]["status"] = "in_progress"

    # Step 2: RAG Search
    if latest_alert:
        rag_query = (
            f"{latest_alert.get('name', '')} {latest_alert.get('mitre', '')} "
            f"{latest_alert.get('zone', '')} {latest_alert.get('wazuh_event', '')}"
        )
    else:
        rag_query = f"{state.get('user_input', '')} Zero Trust containment policy"

    rag_data = json.loads(rag_search_playbooks.invoke({"query": rag_query, "top_k": 3}))
    rag_results = rag_data.get("results", [])
    citations = [r["citation"] for r in rag_results]

    if len(plan) >= 2:
        plan[1]["status"] = "done"
    if len(plan) >= 3:
        plan[2]["status"] = "in_progress"

    # Step 3: Composite Risk Calculation
    if latest_alert:
        src_ip = latest_alert.get("source_ip", "10.0.1.10")
        trust_score = telemetry.get("trust_scores", {}).get(src_ip, 1.0)
        risk = json.loads(
            calculate_composite_risk.invoke(
                {
                    "gnn_score": float(latest_alert.get("gnn_score", 0.0)),
                    "cnn_score": float(latest_alert.get("cnn_score", 0.0)),
                    "zone": latest_alert.get("zone", "external-untrusted"),
                    "current_trust": float(trust_score),
                }
            )
        )
    else:
        src_ip = target if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", target) else "10.0.1.10"
        risk = {
            "fused_score": 0.0,
            "composite_risk": 0.0,
            "conflict_detected": False,
            "conflict_delta": 0.0,
            "recommended_action": "ignore",
        }

    if len(plan) >= 3:
        plan[2]["status"] = "done"
    if len(plan) >= 4:
        plan[3]["status"] = "in_progress"

    detail = (
        f"Inspected {len(alerts)} alert(s) for '{target}'; "
        f"RAG retrieved {len(citations)} citation(s) {citations}; "
        f"composite_risk={risk['composite_risk']}, conflict={risk['conflict_detected']}."
    )

    return {
        **state,
        "plan": plan,
        "telemetry_findings": {"latest_alert": latest_alert, "all_alerts_count": len(alerts), "snapshot": telemetry, "subject_ip": src_ip},
        "rag_results": rag_results,
        "rag_citations": citations,
        "risk_assessment": risk,
        "agent_trace": _trace(state, "Threat Intel & Forensics Agent", "EVIDENCE_CORRELATED", detail),
    }


def response_compliance_agent(state: SOCAgentState) -> SOCAgentState:
    """Agent 3: Proposes containment action, checks NIST policy, and triggers HITL for high-impact actions."""
    findings = state.get("telemetry_findings") or {}
    latest_alert = findings.get("latest_alert")
    subject_ip = findings.get("subject_ip", "10.0.1.10")
    risk = state.get("risk_assessment") or {}
    citations = state.get("rag_citations") or []
    override = state.get("requested_action_override")
    plan = [dict(p) for p in (state.get("plan") or [])]

    action = override or risk.get("recommended_action", "ignore")
    if action == "review_conflict":
        action = "watch"

    mitre = latest_alert.get("mitre", "N/A") if latest_alert else "N/A"
    reason = (
        f"MITRE {mitre} | Composite Risk={risk.get('composite_risk', 0.0)} | "
        f"Conflict={risk.get('conflict_detected', False)} | Citations={', '.join(citations)}"
    )

    llm = get_llm()
    if llm and latest_alert:
        try:
            resp = llm.invoke(
                [
                    SystemMessage(
                        content=(
                            "You are the Response & Compliance Agent in AegisAI-SOC. "
                            "Given the telemetry, risk assessment, and RAG citations, write a concise 2-sentence "
                            "justification citing the [source#section] references. Do NOT invent any numbers or citations."
                        )
                    ),
                    HumanMessage(
                        content=json.dumps(
                            {
                                "alert": latest_alert,
                                "risk": risk,
                                "proposed_action": action,
                                "citations": citations,
                            }
                        )
                    ),
                ]
            )
            reason = resp.content.strip()
        except Exception:
            pass

    proposed = {
        "action": action,
        "ip": subject_ip,
        "mitre": mitre,
        "reason": reason,
        "conflict_detected": bool(risk.get("conflict_detected", False)),
    }

    needs_hitl = action in ("block", "unblock") or bool(risk.get("conflict_detected", False))
    if len(plan) >= 4:
        plan[3]["status"] = "done"
    if len(plan) >= 5:
        plan[4]["status"] = "in_progress"

    if needs_hitl:
        hitl_msg = (
            f"Approval required to {action.upper()} {subject_ip} "
            f"(MITRE {mitre}, Composite Risk {risk.get('composite_risk', 0.0)}).\n"
            f"{reason}\n"
            "Choose Approve, Downgrade to Watch, or Reject below."
        )
        return {
            **state,
            "plan": plan,
            "proposed_action": proposed,
            "hitl_required": True,
            "hitl_status": "pending",
            "final_response": hitl_msg,
            "agent_trace": _trace(
                state,
                "Response & Compliance Agent",
                "HITL_PAUSE",
                f"Paused for operator approval before executing {action.upper()} on {subject_ip}.",
            ),
        }

    return {
        **state,
        "plan": plan,
        "proposed_action": proposed,
        "hitl_required": False,
        "hitl_status": "none",
        "agent_trace": _trace(
            state,
            "Response & Compliance Agent",
            "ACTION_PROPOSED",
            f"Low-impact action {action.upper()} on {subject_ip} cleared without HITL gate.",
        ),
    }


def action_executor_agent(state: SOCAgentState) -> SOCAgentState:
    """Executes the approved/modified PEP action, adapts if PEP fails, and generates an incident report."""
    proposed = dict(state.get("proposed_action") or {})
    hitl_status = state.get("hitl_status", "none")
    hitl_feedback = state.get("hitl_feedback", "")
    citations = state.get("rag_citations") or []
    plan = [dict(p) for p in (state.get("plan") or [])]

    if hitl_status == "rejected":
        if len(plan) >= 5:
            plan[4]["status"] = "adapted"
        msg = f"Action `{proposed.get('action', '').upper()}` on `{proposed.get('ip')}` was REJECTED by operator. Feedback: {hitl_feedback or 'None'}."
        return {
            **state,
            "plan": plan,
            "execution_result": {"status": "rejected", "feedback": hitl_feedback},
            "final_response": msg,
            "agent_trace": _trace(state, "Response & Compliance Agent", "HITL_REJECTED", msg),
        }

    if hitl_status == "modified" and hitl_feedback:
        override = _detect_override(hitl_feedback)
        if override:
            proposed["action"] = override
        elif hitl_feedback.lower().strip() in ("block", "watch", "unblock", "ignore"):
            proposed["action"] = hitl_feedback.lower().strip()

    action = proposed.get("action", "ignore")
    ip = proposed.get("ip", "10.0.1.10")
    reason = proposed.get("reason", "Automated Zero-Trust policy enforcement")
    mitre = proposed.get("mitre", "N/A")

    exec_res = json.loads(pep_firewall_control.invoke({"ip": ip, "action": action, "reason": reason}))

    # Dynamic re-planning on tool failure!
    adapted_note = ""
    if exec_res.get("status") == "error":
        if len(plan) >= 5:
            plan[4]["status"] = "adapted"
        fallback_res = json.loads(pep_firewall_control.invoke({"ip": ip, "action": "watch", "reason": f"Fallback watch after PEP error: {exec_res.get('error')}"}))
        adapted_note = (
            f"PEP tool failed ({exec_res.get('error')}). Dynamically re-planned: "
            f"downgraded to `watch` (TrustStore updated) and escalated via incident report."
        )
        exec_res = {"primary_error": exec_res.get("error"), "fallback": fallback_res, "status": "adapted"}
        trace_action = "REPLAN_ON_TOOL_FAILURE"
        trace_detail = adapted_note
    else:
        if len(plan) >= 5:
            plan[4]["status"] = "done"
        trace_action = "ACTION_EXECUTED"
        trace_detail = f"Executed {action.upper()} on {ip}; new trust score={exec_res.get('new_trust_score')}."

    report_path = ""
    if action in ("block", "watch", "unblock") or exec_res.get("status") == "adapted":
        rep = json.loads(
            generate_incident_report.invoke(
                {
                    "incident_id": f"INC-{int(time.time())}",
                    "ip": ip,
                    "mitre_technique": mitre,
                    "findings": reason,
                    "actions_taken": json.dumps(exec_res),
                    "citations": ", ".join(citations) if citations else "N/A",
                }
            )
        )
        report_path = rep.get("report_path", "")

    summary = (
        f"Executed {action.upper()} on {ip} (MITRE: {mitre}, Status: {exec_res.get('status')})."
    )
    llm = get_llm()
    if llm:
        try:
            resp = llm.invoke(
                [
                    SystemMessage(
                        content=(
                            "You are AegisAI-SOC. Write a clean, plain-English 2-3 sentence executive summary "
                            "of the completed security action for a SOC dashboard. Do NOT use markdown asterisks (**) "
                            "or raw JSON. Mention the IP, action taken, MITRE technique if any, and any adaptation/report."
                        )
                    ),
                    HumanMessage(
                        content=json.dumps(
                            {
                                "ip": ip,
                                "action": action,
                                "mitre": mitre,
                                "status": exec_res.get("status"),
                                "adapted_note": adapted_note,
                                "citations": citations,
                                "report_path": report_path,
                            }
                        )
                    ),
                ]
            )
            summary = resp.content.strip()
        except Exception:
            pass
    elif adapted_note:
        summary += f" {adapted_note}"

    return {
        **state,
        "plan": plan,
        "proposed_action": proposed,
        "execution_result": exec_res,
        "report_path": report_path,
        "final_response": summary,
        "agent_trace": _trace(state, "Response & Compliance Agent", trace_action, trace_detail),
    }


def _route_after_triage(state: SOCAgentState) -> str:
    return END if state.get("clarification_needed") else "forensics"


def _route_after_response(state: SOCAgentState) -> str:
    return END if state.get("hitl_required") and state.get("hitl_status") == "pending" else "execute"


def build_soc_graph():
    graph = StateGraph(SOCAgentState)
    graph.add_node("triage", triage_planner_agent)
    graph.add_node("forensics", forensics_intel_agent)
    graph.add_node("response", response_compliance_agent)
    graph.add_node("execute", action_executor_agent)

    graph.set_entry_point("triage")
    graph.add_conditional_edges("triage", _route_after_triage, {"forensics": "forensics", END: END})
    graph.add_edge("forensics", "response")
    graph.add_conditional_edges("response", _route_after_response, {"execute": "execute", END: END})
    graph.add_edge("execute", END)
    return graph.compile()


_compiled_graph = None


def get_soc_graph():
    global _compiled_graph
    if _compiled_graph is None:
        _compiled_graph = build_soc_graph()
    return _compiled_graph

