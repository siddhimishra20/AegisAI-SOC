# AegisAI-SOC Network Topology & Baseline Profile

## Network Nodes
1. **attacker** (`10.0.1.10`, zone: `external-untrusted`): External threat actor / red-team node.
2. **pep-gateway** (`10.0.2.1`, zone: `pep`): Policy Enforcement Point router running `nftables` dynamic blocklists.
3. **victim-critical** (`10.0.4.10`, zone: `protected-critical`): Sensitive internal database & critical services.
4. **victim-user** (`10.0.5.10`, zone: `internal-user`): Standard internal user workstation.

## Benign Baseline Traffic
- **Authorized Health Polling**: Periodic single HTTP GET `/health` requests from `victim-user` (`10.0.5.10`) to `victim-critical` (`10.0.4.10`). Expected ML class: `normal`, fused score <= 0.15, action: `ignore`.

