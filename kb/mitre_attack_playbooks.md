# MITRE ATT&CK Enterprise Playbooks for AegisAI-SOC

## T1046 — Network Service Discovery (Port Scan / TCP Connect Scan)
- **Indicators**: Half-open SYN probes or rapid full-handshake sweeps across multiple ports (e.g., ports 1–100 or 80, 443, 8000, 8080). High EdgeGNN topological anomaly (> 0.45).
- **Severity**: High / Critical when targeting `protected-critical` (`10.0.4.10`).
- **Recommended Containment**: Isolate source IP via PEP `nftables` (`block`) if fused score > 0.30; otherwise place under `watch` and reduce trust score by 0.30.
- **Reference**: MITRE ATT&CK T1046.

## T1499.001 — Endpoint Denial of Service: OS / Service Exhaustion
- **Indicators**: Rapid sequential HTTP GET/POST bursts (> 15 requests/sec) causing volumetric spike. High TrafficCNN score (> 0.50).
- **Severity**: High.
- **Recommended Containment**: Rate-limit or `block` source IP at Policy Enforcement Point (`pep-gateway`) and log incident.
- **Reference**: MITRE ATT&CK T1499.001.

## T1021 & T1021.004 — Remote Services & SSH Lateral Movement
- **Indicators**: Internal pivot from `victim-user` (`10.0.5.10`) toward `victim-critical` (`10.0.4.10`) across sensitive ports (21, 22, 80, 443, 3306) or repeated SSH handshakes.
- **Severity**: Critical (east-west zone boundary violation).
- **Recommended Containment**: Immediate `block` recommendation, **MUST require Human-in-the-Loop (HITL) approval** when isolating an internal `victim-user` node to avoid disrupting legitimate business operations unless insider honeytoken is triggered.
- **Reference**: MITRE ATT&CK T1021, T1021.004.

## T1083 — File and Directory Discovery
- **Indicators**: HTTP endpoint fuzzing probes (`/admin`, `/api`, `/config`, `/.env`). Moderate-to-high GNN+CNN fused score.
- **Severity**: Medium to High.
- **Recommended Containment**: `watch` or `block` depending on target zone criticality.
- **Reference**: MITRE ATT&CK T1083.

## T1041 — Exfiltration Over C2 Channel
- **Indicators**: Reverse outbound POST transfer from `victim-critical` (`10.0.4.10`) to external `attacker` (`10.0.1.10`).
- **Severity**: Critical.
- **Recommended Containment**: Block outbound C2 destination and isolate compromised session; escalate to SOC Lead via HITL.
- **Reference**: MITRE ATT&CK T1041.

## T1018 — Remote System Discovery (Ping Sweep / Internal Crawl)
- **Indicators**: Rapid ICMP echo requests or high-frequency internal web requests across zone boundaries.
- **Severity**: Medium (`watch` if external ping sweep with fused score 0.15–0.30; `block` if internal crawl targeting `protected-critical`).
- **Reference**: MITRE ATT&CK T1018.

