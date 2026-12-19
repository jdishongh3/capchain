# `capchain` — Cryptographic Capability Attenuation (Macaroons), Anti-Taint-Laundering Multi-Agent Delegation & Merkle Receipts

[![CI](https://github.com/jdishongh3/capchain/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/capchain/actions/workflows/ci.yml)
[![Web Crypto Playground](https://img.shields.io/badge/Live_Playground-Web_Crypto_HMAC--SHA256-ec4899.svg)](https://jdishongh3.github.io/capchain/playground.html)
[![8-Attack Chaos Report](https://img.shields.io/badge/Chaos_Report-8%2F8_Attacks_Defeated-22c55e.svg)](https://jdishongh3.github.io/capchain/report.html)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0_(Pure_Stdlib)-38bdf8.svg)](pyproject.toml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Author:** **Jacob William Dishongh** ([`@jdishongh3`](https://github.com/jdishongh3)) — Principal AI Security Architect & Adversarial Systems Researcher  
**Live Interactive Web Crypto Playground:** [https://jdishongh3.github.io/capchain/playground.html](https://jdishongh3.github.io/capchain/playground.html) *(real browser `crypto.subtle` HMAC-SHA256 + RFC 6962 Merkle proofs — try attacking the token live!)*  
**Live 8-Attack Multi-Agent Chaos Report:** [https://jdishongh3.github.io/capchain/report.html](https://jdishongh3.github.io/capchain/report.html)

`capchain` eliminates **ambient authority** and **multi-agent taint laundering** across autonomous AI swarms (`Root Orchestrator → Planner → Subagents → Tool Gateway`). Built on **NDSS 2014 Chained HMAC-SHA256 Macaroons** with **Third-Party Discharge Tokens** and **RFC 6962 Domain-Separated Binary Merkle Receipts**, `capchain` enables any agent to **offline-attenuate** capabilities in **~18 µs** without holding root secrets, prevents any compromised subagent from stripping caveats or laundering untrusted taint back to `TRUSTED`, and produces **$O(\log N)$ Selective-Disclosure Compliance Proofs** with **zero external dependencies**.

---

## The Multi-Agent Security Problem: Ambient Authority & Taint Laundering

When an Orchestrator spawns Subagent A (which reads an untrusted webpage) and Subagent A delegates to Subagent B (which holds a GitHub or Stripe token):
1. **Ambient Bearer Tokens** give every compromised subagent the full permissions of the orchestrator.
2. **Multi-Agent Taint Laundering** lets a prompt-injected research agent hide its untrusted provenance by delegating a clean-looking task to a privileged coding or finance agent.
3. **Distributed Budget Smurfing** lets a compromised swarm split an unauthorized `$100` action into twenty `$5` subagent calls.

`capchain` solves all three **cryptographically**.

---

## Cryptographic Construction

### 1. Chained HMAC-SHA256 Macaroons & Offline Attenuation (`capchain_v1.<base64url>`)
$$\sigma_0 = \text{HMAC-SHA256}\!\left(K_{\text{root}},\ \texttt{"capchain:v1:root|"} \parallel \text{canonical}(\text{header})\right)$$
$$\sigma_i = \text{HMAC-SHA256}\!\left(\sigma_{i-1},\ \texttt{"capchain:v1:fp|"} \parallel \text{canonical}(\text{caveat}_i)\right)$$

Any subagent holding token $T$ can append narrower caveats (`allowed_tools`, `max_spend_usd`, `max_depth`, `expires_at`, `delegate_agent`, `context_integrity=UNTRUSTED`) **completely offline without knowing $K_{\text{root}}$**. During verification, the Gateway folds caveats **monotonically**:
- `allowed_tools` → set intersection (can only shrink)
- `max_spend_usd`, `max_depth`, `expires_at` → minimum (can only tighten)
- `context_integrity` → minimum (**anti-taint-laundering**: even if a child appends `TRUSTED`, the folded integrity remains `UNTRUSTED`)

### 2. Third-Party Discharge Macaroons (Out-of-Band HITL Approval)
Sensitive tools carry a `third_party_caveat` sealing a random caveat key $c_k$ twice via Encrypt-then-MAC (`HMAC-SHA256-CTR + HMAC-SHA256`): `cid` under the HITL service key $K_{\text{tp}}$ and `vid` under $\sigma_{i-1}$. The approval service unseals `cid` and mints a Discharge Macaroon bound to the exact root signature via $\text{HMAC-SHA256}(\sigma_{\text{root}}, \sigma_{\text{discharge}})$—preventing discharge replay across tokens.

### 3. RFC 6962 Domain-Separated Binary SHA-256 Merkle Execution Receipts
Every allowed and blocked gateway invocation is hashed as `SHA256(0x00 || canonical(leaf))` with internal nodes `SHA256(0x01 || left || right)`, defending against second-preimage attacks and enabling **$O(\log N)$ Selective-Disclosure Proofs** proving a specific action obeyed every caveat without exposing sibling prompts or PII.

---

## 8-Scenario Multi-Agent Adversarial Chaos Matrix (`capchain demo`)

| ID | Adversarial Attack Vector | Result | Cryptographic / Protocol Mechanism |
| :--- | :--- | :---: | :--- |
| `ATK-01` | Caveat Stripping & Privilege Widening | **DEFEATED** | Chained HMAC-SHA256 signature verification |
| `ATK-02` | Multi-Agent Taint Laundering (`UNTRUSTED → TRUSTED`) | **DEFEATED** | Monotonic `min` integrity folding across chain |
| `ATK-03` | Distributed Budget Smurfing Across Subagents | **DEFEATED** | Atomic per-root-token spend ledger + spend caveat |
| `ATK-04` | HITL Discharge & Nonce Replay on Mutated Args | **DEFEATED** | Argument-SHA256 caveat + bound discharge + nonce guard |
| `ATK-05` | Recursive Subagent Fork / Depth Bomb (`depth 4 > 3`) | **DEFEATED** | Monotonic `max_depth` caveat enforcement |
| `ATK-06` | Cross-Tenant Confused-Deputy Delegation | **DEFEATED** | Immutable root `tenant` caveat enforcement |
| `ATK-07` | Post-Revocation Execution by Downstream Child | **DEFEATED** | Transitive delegation-hop CRL revocation check |
| `ATK-08` | Merkle Execution Receipt Tampering / Log Forgery | **DEFEATED** | RFC 6962 domain-separated binary Merkle inclusion proof |

---

## Measured Cryptographic Overhead (`capchain bench`)

Pure Python stdlib (`0` third-party dependencies), measured across 1,000 iterations:

| Operation | p50 Latency | p95 Latency |
| :--- | :---: | :---: |
| **Offline Attenuation (+2 caveats, no root key)** | **`17.8 µs`** | **`24.0 µs`** |
| **Full 7-Caveat Chain HMAC-SHA256 Verification** | **`50.6 µs`** (`~18,760 ops/sec`) | **`68.7 µs`** |
| **64-Leaf RFC 6962 Merkle Proof Export + Verify** | **`93.9 µs`** | — |

---

## Quickstart

```bash
git clone https://github.com/jdishongh3/capchain.git
cd capchain
python3 -m venv .venv
./.venv/bin/pip install --no-deps -e .

# 1. Run all cryptography, exhaustive Merkle (N=1..33), and 8-attack chaos tests
./.venv/bin/python -m unittest discover -s tests -v

# 2. Run the live 8-attack multi-agent chaos suite + export Selective-Disclosure Merkle Proof & HTML report
./.venv/bin/capchain demo --proof-out selective-proof.json --report chaos-report.html
./.venv/bin/capchain verify-proof selective-proof.json

# 3. Mint & offline-attenuate portable capability tokens via CLI
TOKEN=$(./.venv/bin/capchain mint --tenant acme --tools read_file,open_pr --max-spend 15 | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")
CHILD=$(./.venv/bin/capchain attenuate "$TOKEN" --agent worker-1 --tools read_file --max-spend 4 | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")
./.venv/bin/capchain verify "$CHILD" --tool read_file --tenant acme --spend 2

# 4. Run microbenchmark
./.venv/bin/capchain bench --iterations 1000
```

---

## The Complete 4-Pillar `@jdishongh3` Enterprise Agentic Security Stack

1. **Multi-Agent Cryptographic Capability Delegation & Merkle Receipts:** [`jdishongh3/capchain`](https://github.com/jdishongh3/capchain) *(this repository)*
2. **Pre-Deployment Formal Bounded Model Checking & Min-Cut Policy Synthesis:** [`jdishongh3/flowproof`](https://github.com/jdishongh3/flowproof)
3. **Runtime Wire-Level Dual-Lattice IFC & Forensic MCP Proxy:** [`jdishongh3/mcp-lattice`](https://github.com/jdishongh3/mcp-lattice)
4. **Enterprise Doctrine & Pydantic Guardrail Primitives:** [`jdishongh3/trajectory-gap`](https://github.com/jdishongh3/trajectory-gap) — companion to *The Trajectory Gap* (**ISBN `979-8-1541-3749-9`**)
