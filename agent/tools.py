"""Functional LangChain tools for AegisAI-SOC agents."""

import json
import os
import time
from langchain_core.tools import tool
from agent.rag import get_kb
from agent.simulator import get_simulator

REPORTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "reports"))


@tool
def query_network_telemetry(target: str = "all") -> str:
    """Query live/simulated network alerts, GNN+CNN anomaly scores, firewall state, and trust scores.
    Args:
        target: IP address (e.g. '10.0.1.10'), node name ('attacker', 'victim-user', 'victim-critical'), zone, or 'all'.
    """
    sim = get_simulator()
    data = sim.get_telemetry(target)
    return json.dumps(data, indent=2)


@tool
def rag_search_playbooks(query: str, top_k: int = 3) -> str:
    """Search the cybersecurity knowledge base (MITRE ATT&CK, NIST Zero-Trust, topology baseline).
    Always cite returned [source#section] references in your analysis.
    """
    kb = get_kb()
    chunks = kb.search(query, top_k=top_k)
    if not chunks:
        return json.dumps({"results": [], "note": "No matching KB entries found."})
    return json.dumps(
        {
            "results": [
                {
                    "citation": c.to_citation(),
                    "relevance": c.score,
                    "content": c.content,
                }
                for c in chunks
            ]
        },
        indent=2,
    )


@tool
def calculate_composite_risk(
    gnn_score: float, cnn_score: float, zone: str, current_trust: float = 1.0
) -> str:
    """Compute composite Zero-Trust risk score, detect GNN vs CNN signal conflicts, and recommend a policy tier."""
    fused = round(0.55 * gnn_score + 0.45 * cnn_score, 3)
    zone_multiplier = 1.2 if "critical" in zone.lower() else 1.0
    trust_penalty = round((1.0 - current_trust) * 0.25, 3)
    composite_risk = round(min(1.0, fused * zone_multiplier + trust_penalty), 3)
    conflict_detected = abs(gnn_score - cnn_score) > 0.40

    if conflict_detected:
        recommended = "review_conflict"
    elif composite_risk > 0.30:
        recommended = "block"
    elif composite_risk > 0.15:
        recommended = "watch"
    else:
        recommended = "ignore"

    return json.dumps(
        {
            "fused_score": fused,
            "composite_risk": composite_risk,
            "conflict_detected": conflict_detected,
            "conflict_delta": round(abs(gnn_score - cnn_score), 3),
            "recommended_action": recommended,
        },
        indent=2,
    )


@tool
def pep_firewall_control(ip: str, action: str, reason: str) -> str:
    """Execute a Policy Enforcement Point (PEP) firewall action ('block', 'watch', 'unblock', 'ignore') on an IP."""
    sim = get_simulator()
    try:
        res = sim.apply_pep_action(ip=ip, action=action, reason=reason)
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"status": "error", "ip": ip, "action": action, "error": str(e)}, indent=2)


@tool
def generate_incident_report(
    incident_id: str,
    ip: str,
    mitre_technique: str,
    findings: str,
    actions_taken: str,
    citations: str,
) -> str:
    """Generate a structured Markdown SOC incident report and save it to reports/."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    safe_id = "".join(c for c in incident_id if c.isalnum() or c in ("-", "_")) or f"INC-{int(time.time())}"
    path = os.path.join(REPORTS_DIR, f"{safe_id}.md")
    content = (
        f"# AegisAI-SOC Incident Report: {safe_id}\n\n"
        f"- **Target/Source IP**: `{ip}`\n"
        f"- **MITRE ATT&CK**: {mitre_technique}\n"
        f"- **Generated At**: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}\n\n"
        f"## Findings\n{findings}\n\n"
        f"## Actions Taken\n{actions_taken}\n\n"
        f"## Knowledge Base Citations\n{citations}\n"
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return json.dumps({"status": "saved", "report_path": path, "incident_id": safe_id}, indent=2)


ALL_TOOLS = [
    query_network_telemetry,
    rag_search_playbooks,
    calculate_composite_risk,
    pep_firewall_control,
    generate_incident_report,
]

