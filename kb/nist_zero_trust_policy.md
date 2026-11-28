# NIST SP 800-207 Zero-Trust & NIST SP 800-61 Incident Response Policy

## 1. Zone Criticality & Trust Baseline
- **protected-critical** (`10.0.4.10`): Crown-jewel database & core API tier. Default trust = 1.0. Any anomalous cross-zone traffic with fused ML score > 0.25 requires containment review.
- **internal-user** (`10.0.5.10`): Corporate workstation/user tier. Default trust = 1.0. Disrupting this node impacts employees; blocking requires HITL confirmation unless an insider honeytoken is accessed.
- **external-untrusted** (`10.0.1.10`): External/DMZ perimeter. Zero implicit trust; aggressive containment permitted upon HITL approval.

## 2. Decision Thresholds & Conflicting Signals
- **Fused ML Score > 0.30**: Candidate for `block`.
- **Fused ML Score 0.15 – 0.30**: Candidate for `watch` (reduce trust score by 0.30, monitor closely).
- **Fused ML Score <= 0.15**: Benign (`ignore`), maintain trust score.
- **Conflicting Signals Rule**: If GNN topological score and CNN volumetric score disagree by > 0.40 (e.g., high GNN > 0.70 but low CNN < 0.20), or if an internal node has high trust (>= 0.80) despite a moderate alert, the agent MUST NOT auto-block silently; it must flag the conflict, gather additional telemetry, and request Human-in-the-Loop (HITL) review.

## 3. Human-in-the-Loop (HITL) Governance
- All **high-consequence firewall mutations** (`block` or `unblock` on PEP `nftables`) MUST pause for operator review and approval.
- Operators may **Approve**, **Modify** (e.g., downgrade `block` to `watch` or change target IP), or **Reject** with feedback, and the agent must adapt its execution plan accordingly.

## 4. Tool Failure & Resilience Policy
- If the Policy Enforcement Point (`pep_firewall_control`) fails or times out, the Response Agent must NOT crash: it must log the failure, re-plan to apply an alternative mitigation (e.g., downgrade to `watch` + generate an urgent escalation incident report), and notify the operator.

