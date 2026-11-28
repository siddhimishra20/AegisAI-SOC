"""Standalone network & ML telemetry simulator for AegisAI-SOC (no Docker required)."""

import time
from typing import Dict, List, Optional
from agent.trust_store import TrustStore

SCENARIOS: Dict[str, dict] = {
    "port_scan": {
        "name": "TCP SYN Port Scan",
        "mitre": "T1046",
        "source_ip": "10.0.1.10",
        "source_node": "attacker",
        "target_ip": "10.0.4.10",
        "target_node": "victim-critical",
        "zone": "protected-critical",
        "gnn_score": 0.88,
        "cnn_score": 0.79,
        "fused_score": 0.85,
        "wazuh_event": "syn_port_scan_1_100",
        "summary": "Half-open SYN probes from 10.0.1.10 to 10.0.4.10 across ports 1-100.",
    },
    "http_burst": {
        "name": "HTTP Request Burst",
        "mitre": "T1499.001",
        "source_ip": "10.0.1.10",
        "source_node": "attacker",
        "target_ip": "10.0.4.10",
        "target_node": "victim-critical",
        "zone": "protected-critical",
        "gnn_score": 0.42,
        "cnn_score": 0.91,
        "fused_score": 0.72,
        "wazuh_event": "http_flood_burst",
        "summary": "Rapid sequential HTTP GET burst (15+ req/s) targeting victim-critical.",
    },
    "lateral_movement": {
        "name": "Internal Lateral Sweep",
        "mitre": "T1021",
        "source_ip": "10.0.5.10",
        "source_node": "victim-user",
        "target_ip": "10.0.4.10",
        "target_node": "victim-critical",
        "zone": "protected-critical",
        "gnn_score": 0.84,
        "cnn_score": 0.65,
        "fused_score": 0.78,
        "wazuh_event": "internal_lateral_syn_sweep",
        "summary": "Internal pivot SYN scan from victim-user (10.0.5.10) to ports 21,22,80,443,3306 on victim-critical.",
    },
    "web_dir_discovery": {
        "name": "Web Directory Discovery",
        "mitre": "T1083",
        "source_ip": "10.0.1.10",
        "source_node": "attacker",
        "target_ip": "10.0.4.10",
        "target_node": "victim-critical",
        "zone": "protected-critical",
        "gnn_score": 0.51,
        "cnn_score": 0.58,
        "fused_score": 0.55,
        "wazuh_event": "http_dir_fuzzing",
        "summary": "HTTP endpoint fuzzing (/admin, /api, /config) from 10.0.1.10.",
    },
    "ssh_probing": {
        "name": "SSH Connection Probing",
        "mitre": "T1021.004",
        "source_ip": "10.0.1.10",
        "source_node": "attacker",
        "target_ip": "10.0.4.10",
        "target_node": "victim-critical",
        "zone": "protected-critical",
        "gnn_score": 0.69,
        "cnn_score": 0.62,
        "fused_score": 0.66,
        "wazuh_event": "ssh_bruteforce_probe",
        "summary": "Repeated TCP handshakes to port 22 on victim-critical.",
    },
    "exfiltration": {
        "name": "Outbound Exfiltration Flow",
        "mitre": "T1041",
        "source_ip": "10.0.4.10",
        "source_node": "victim-critical",
        "target_ip": "10.0.1.10",
        "target_node": "attacker",
        "zone": "external-untrusted",
        "gnn_score": 0.77,
        "cnn_score": 0.81,
        "fused_score": 0.79,
        "wazuh_event": "reverse_c2_exfiltration",
        "summary": "Suspicious reverse outbound POST transfer from database node 10.0.4.10 to 10.0.1.10.",
    },
    "ping_sweep": {
        "name": "Ping Sweep Reachability",
        "mitre": "T1018",
        "source_ip": "10.0.1.10",
        "source_node": "attacker",
        "target_ip": "10.0.4.10",
        "target_node": "victim-critical",
        "zone": "protected-critical",
        "gnn_score": 0.24,
        "cnn_score": 0.21,
        "fused_score": 0.23,
        "wazuh_event": "icmp_ping_sweep",
        "summary": "Rapid ICMP echo requests testing host presence on 10.0.4.10.",
    },
    "conflicting_signal": {
        "name": "Stealthy Anomaly (Conflicting ML Signals)",
        "mitre": "T1021",
        "source_ip": "10.0.5.10",
        "source_node": "victim-user",
        "target_ip": "10.0.4.10",
        "target_node": "victim-critical",
        "zone": "protected-critical",
        "gnn_score": 0.82,
        "cnn_score": 0.12,
        "fused_score": 0.28,
        "wazuh_event": "low_volume_topology_drift",
        "summary": "High topological anomaly (GNN=0.82) with low packet volume (CNN=0.12) from trusted internal node.",
    },
    "benign_health": {
        "name": "Authorized Health Polling",
        "mitre": "BENIGN",
        "source_ip": "10.0.5.10",
        "source_node": "victim-user",
        "target_ip": "10.0.4.10",
        "target_node": "victim-critical",
        "zone": "protected-critical",
        "gnn_score": 0.04,
        "cnn_score": 0.06,
        "fused_score": 0.05,
        "wazuh_event": "authorized_health_polling",
        "summary": "Single legitimate HTTP GET /health from 10.0.5.10 to 10.0.4.10.",
    },
}


class StandaloneSOCSimulator:
    """In-memory + SQLite-backed simulator for standalone SOC demos and evaluation."""

    def __init__(self):
        self.trust = TrustStore()
        self.blocked_ips: List[str] = []
        self.watched_ips: List[str] = []
        self.alerts: List[dict] = []
        self.simulate_pep_failure: bool = False
        # Seed baseline nodes in TrustStore
        for ip in ("10.0.1.10", "10.0.4.10", "10.0.5.10"):
            self.trust.get_score(ip)

    def inject_scenario(self, scenario_key: str) -> dict:
        if scenario_key not in SCENARIOS:
            raise ValueError(f"Unknown scenario '{scenario_key}'. Available: {list(SCENARIOS.keys())}")
        sc = dict(SCENARIOS[scenario_key])
        sc["scenario_key"] = scenario_key
        sc["timestamp"] = time.time()
        self.alerts.append(sc)
        return sc

    def inject_custom_alert(self, alert: dict) -> dict:
        alert = dict(alert)
        alert.setdefault("timestamp", time.time())
        self.alerts.append(alert)
        return alert

    def get_telemetry(self, target: str = "all") -> dict:
        target = (target or "all").strip().lower()
        node_map = {"attacker": "10.0.1.10", "victim-critical": "10.0.4.10", "victim-user": "10.0.5.10"}
        resolved_ip = node_map.get(target, target)

        matching_alerts = (
            self.alerts
            if target in ("all", "*", "")
            else [
                a
                for a in self.alerts
                if a.get("source_ip", "").lower() == resolved_ip
                or a.get("target_ip", "").lower() == resolved_ip
                or a.get("zone", "").lower() == target
                or a.get("source_node", "").lower() == target
            ]
        )
        trust_scores = {
            ip: self.trust.get_score(ip)
            for ip in ("10.0.1.10", "10.0.4.10", "10.0.5.10")
        }
        return {
            "alerts": matching_alerts[-10:],
            "blocked_ips": list(self.blocked_ips),
            "watched_ips": list(self.watched_ips),
            "trust_scores": trust_scores,
            "simulate_pep_failure": self.simulate_pep_failure,
        }

    def apply_pep_action(self, ip: str, action: str, reason: str, confidence: float = 0.85) -> dict:
        action = action.lower().strip()
        if self.simulate_pep_failure and action in ("block", "unblock"):
            raise RuntimeError("PEP nftables service unreachable (simulated 503 timeout).")

        current = self.trust.get_score(ip)
        if action == "block":
            if ip not in self.blocked_ips:
                self.blocked_ips.append(ip)
            if ip in self.watched_ips:
                self.watched_ips.remove(ip)
            self.trust.update_score(ip, 0.0)
        elif action == "watch":
            if ip not in self.watched_ips and ip not in self.blocked_ips:
                self.watched_ips.append(ip)
            self.trust.update_score(ip, round(max(0.1, current - 0.3), 2))
        elif action == "unblock":
            if ip in self.blocked_ips:
                self.blocked_ips.remove(ip)
            self.trust.update_score(ip, 0.7)
        elif action == "ignore":
            pass
        else:
            raise ValueError(f"Unsupported PEP action '{action}'. Must be block|watch|unblock|ignore.")

        self.trust.log_action(ip, action, confidence, reason)
        return {
            "status": "success",
            "ip": ip,
            "action": action,
            "new_trust_score": self.trust.get_score(ip),
            "blocked_ips": list(self.blocked_ips),
            "watched_ips": list(self.watched_ips),
        }

    def reset(self) -> None:
        self.blocked_ips.clear()
        self.watched_ips.clear()
        self.alerts.clear()
        self.simulate_pep_failure = False
        self.trust.cursor.execute("DELETE FROM trust_scores")
        self.trust.cursor.execute("DELETE FROM actions")
        self.trust.conn.commit()
        for ip in ("10.0.1.10", "10.0.4.10", "10.0.5.10"):
            self.trust.get_score(ip)


_sim_instance: Optional[StandaloneSOCSimulator] = None


def get_simulator() -> StandaloneSOCSimulator:
    global _sim_instance
    if _sim_instance is None:
        _sim_instance = StandaloneSOCSimulator()
    return _sim_instance

