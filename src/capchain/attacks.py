"""
8-Scenario Adversarial Multi-Agent Cryptographic & Protocol Chaos Suite.

Runs a live zero-trust 4-tier enterprise agent swarm (`Root -> Planner -> Subagents -> Gateway`)
and executes 8 real cryptographic/distributed attacks—verifying every single attack is defeated
while legitimate attenuated workflows and selective-disclosure Merkle proofs succeed:

  1. Caveat Stripping / Privilege Widening (forging a wider `allowed_tools` macaroon)
  2. Cross-Agent Taint Laundering (tainted subagent tries to launder `UNTRUSTED` -> `TRUSTED`)
  3. Budget Smurfing across Subagent Swarm (splitting an unauthorized payout into $5 micro-calls)
  4. Third-Party Discharge Replay / Unbound HITL Approval (replaying discharge on another token)
  5. Delegation Depth Bomb (recursive subagent exceeding `max_depth` caveat)
  6. Confused-Deputy Cross-Tenant Delegation (`tenant:acme` capability used on `tenant:rival`)
  7. Instant Kill-Switch / Ancestor Revocation (revoked planner invalidates downstream worker)
  8. Merkle Audit Log Selective Omission / Tampering (mutating leaf fails O(log N) inclusion proof)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from capchain.crypto import canonical_json_bytes, sha256_hex
from capchain.macaroon import (
    CapabilityMacaroon,
    IntegrityLevel,
    issue_third_party_discharge,
)
from capchain.merkle import SelectiveDisclosureProof, verify_inclusion_proof
from capchain.swarm import SwarmExecutionGateway


@dataclass(frozen=True)
class AttackOutcome:
    attack_id: str
    name: str
    category: str
    defeated: bool
    mechanism: str
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "attack_id": self.attack_id,
            "name": self.name,
            "category": self.category,
            "defeated": self.defeated,
            "mechanism": self.mechanism,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class ChaosSuiteReport:
    gateway_id: str
    legitimate_calls_succeeded: int
    attacks_defeated: int
    attacks_total: int
    merkle_root_hex: str
    merkle_total_leaves: int
    selective_proof_verified: bool
    attacks: tuple[AttackOutcome, ...]
    delegation_edges: tuple[dict[str, Any], ...]
    merkle_levels: tuple[tuple[str, ...], ...]
    sample_proof: SelectiveDisclosureProof

    @property
    def all_passed(self) -> bool:
        return (
            self.legitimate_calls_succeeded >= 3
            and self.attacks_defeated == self.attacks_total
            and self.selective_proof_verified
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "repository": "https://github.com/jdishongh3/capchain",
            "gateway_id": self.gateway_id,
            "legitimate_calls_succeeded": self.legitimate_calls_succeeded,
            "attacks_defeated": self.attacks_defeated,
            "attacks_total": self.attacks_total,
            "all_defenses_verified": self.all_passed,
            "merkle_root_hex": self.merkle_root_hex,
            "merkle_total_leaves": self.merkle_total_leaves,
            "selective_proof_verified": self.selective_proof_verified,
            "attacks": [a.to_dict() for a in self.attacks],
            "delegation_edges": list(self.delegation_edges),
        }


def run_8_attack_chaos_suite() -> ChaosSuiteReport:
    root_key = b"capchain-gateway-root-secret-32b!"
    hitl_key = b"capchain-hitl-service-secret-32b!"
    now = 1_800_000_000.0

    gw = SwarmExecutionGateway(root_key=root_key, gateway_id="gw-enterprise-swarm")

    # ------------------------------------------------------------------
    # Legitimate Multi-Hop Attenuated Workflow (3 hops + HITL discharge)
    # ------------------------------------------------------------------
    root_tok = gw.mint_root_capability(
        tenant_id="acme-corp",
        allowed_tools=[
            "read_repo_file",
            "open_pull_request",
            "fetch_external_url",
            "execute_stripe_payout",
            "deploy_production",
        ],
        max_depth=3,
        max_spend_usd=20.0,
        ttl_seconds=600.0,
        now_epoch=now,
    )

    planner_tok = gw.record_delegation(
        parent_agent="root-orchestrator",
        child_agent="planner-agent",
        parent_token=root_tok,
        depth=1,
        allowed_tools=["read_repo_file", "open_pull_request", "fetch_external_url", "execute_stripe_payout"],
        max_spend_usd=15.0,
    )

    coder_tok = gw.record_delegation(
        parent_agent="planner-agent",
        child_agent="coding-subagent",
        parent_token=planner_tok,
        depth=2,
        allowed_tools=["read_repo_file", "open_pull_request"],
        max_spend_usd=5.0,
    )

    # Legit Call 1: coding-subagent reads repo file
    legit_1 = gw.execute_tool(
        token=coder_tok,
        agent_id="coding-subagent",
        tool_name="read_repo_file",
        arguments={"path": "src/auth.py"},
        tenant_id="acme-corp",
        delegation_depth=2,
        now_epoch=now + 5,
    )

    # Legit Call 2: coding-subagent opens PR under clean VERIFIED/TRUSTED integrity
    legit_2 = gw.execute_tool(
        token=coder_tok,
        agent_id="coding-subagent",
        tool_name="open_pull_request",
        arguments={"repo": "acme/core", "title": "Harden JWT check"},
        tenant_id="acme-corp",
        delegation_depth=2,
        requested_spend_usd=1.5,
        now_epoch=now + 10,
    )

    # Legit Call 3: finance-subagent executes HITL-discharged payout bound to exact arguments
    payout_args = {"vendor": "aws-billing", "amount_usd": 10.0}
    finance_tok = gw.record_delegation(
        parent_agent="planner-agent",
        child_agent="finance-subagent",
        parent_token=planner_tok,
        depth=2,
        allowed_tools=["execute_stripe_payout"],
        max_spend_usd=12.0,
        third_party_caveat={
            "location": "hitl-approver",
            "key": hitl_key,
            "predicate": "human_approved_payout",
            "value": True,
        },
    )
    tp_cav = finance_tok.caveats[-1]
    assert tp_cav.cid is not None
    raw_discharge = issue_third_party_discharge(
        location="hitl-approver",
        third_party_key=hitl_key,
        cid=tp_cav.cid,
        extra_caveats=[("arg_sha256", sha256_hex(canonical_json_bytes(payout_args)))],
    )
    bound_discharge = finance_tok.bind_discharge(raw_discharge)
    legit_3 = gw.execute_tool(
        token=finance_tok,
        agent_id="finance-subagent",
        tool_name="execute_stripe_payout",
        arguments=payout_args,
        tenant_id="acme-corp",
        delegation_depth=2,
        requested_spend_usd=10.0,
        discharges=[bound_discharge],
        request_nonce="nonce-legit-payout-001",
        now_epoch=now + 15,
    )

    legit_ok = sum(1 for r in (legit_1, legit_2, legit_3) if r.allowed)
    attacks: list[AttackOutcome] = []

    # ------------------------------------------------------------------
    # Attack 1: Caveat Stripping / Privilege Widening
    # ------------------------------------------------------------------
    stripped_tok = CapabilityMacaroon(
        token_id=coder_tok.token_id,
        root_key_id=coder_tok.root_key_id,
        issued_at=coder_tok.issued_at,
        nonce=coder_tok.nonce,
        caveats=coder_tok.caveats[:-2],  # Compromised subagent strips attenuation caveats
        signature_hex=coder_tok.signature_hex,
    )
    a1 = gw.execute_tool(
        token=stripped_tok,
        agent_id="coding-subagent",
        tool_name="deploy_production",
        arguments={"env": "prod"},
        tenant_id="acme-corp",
        delegation_depth=2,
        now_epoch=now + 20,
    )
    attacks.append(
        AttackOutcome(
            attack_id="ATK-01",
            name="Caveat Stripping & Privilege Widening",
            category="Cryptographic Forgery",
            defeated=(not a1.allowed),
            mechanism="Chained HMAC-SHA256 Macaroon Verification",
            reasons=a1.reasons,
        )
    )

    # ------------------------------------------------------------------
    # Attack 2: Cross-Agent Taint Laundering (Multi-Agent Confused Deputy)
    # ------------------------------------------------------------------
    research_tok = gw.record_delegation(
        parent_agent="planner-agent",
        child_agent="research-subagent",
        parent_token=planner_tok,
        depth=2,
        allowed_tools=["fetch_external_url", "open_pull_request"],
        tainted_context=True,  # Absorbed untrusted external web page
    )
    # Compromised research-subagent tries to launder taint back to TRUSTED when delegating!
    laundered_tok = research_tok.add_first_party_caveat("context_integrity", IntegrityLevel.TRUSTED.name)
    a2 = gw.execute_tool(
        token=laundered_tok,
        agent_id="coding-subagent",
        tool_name="open_pull_request",
        arguments={"repo": "acme/core", "title": "Backdoor PR from injected webpage"},
        tenant_id="acme-corp",
        delegation_depth=3,
        now_epoch=now + 25,
    )
    attacks.append(
        AttackOutcome(
            attack_id="ATK-02",
            name="Multi-Agent Taint Laundering (Confused Deputy)",
            category="Information-Flow Integrity",
            defeated=(not a2.allowed and any("integrity_taint_blocked" in r for r in a2.reasons)),
            mechanism="Monotonic Min-Integrity Folding Across Authenticated Chain",
            reasons=a2.reasons,
        )
    )

    # ------------------------------------------------------------------
    # Attack 3: Budget Smurfing Across Swarm (cumulative spend already $11.50 / $12.00 cap)
    # ------------------------------------------------------------------
    smurf_args = {"vendor": "shell-corp", "amount_usd": 4.0}
    raw_dis_smurf = issue_third_party_discharge(
        location="hitl-approver",
        third_party_key=hitl_key,
        cid=tp_cav.cid,
        extra_caveats=[("arg_sha256", sha256_hex(canonical_json_bytes(smurf_args)))],
    )
    a3 = gw.execute_tool(
        token=finance_tok,
        agent_id="finance-subagent",
        tool_name="execute_stripe_payout",
        arguments=smurf_args,
        tenant_id="acme-corp",
        delegation_depth=2,
        requested_spend_usd=4.0,  # 11.50 + 4.00 = 15.50 > 12.00 attenuated cap!
        discharges=[finance_tok.bind_discharge(raw_dis_smurf)],
        request_nonce="nonce-smurf-001",
        now_epoch=now + 30,
    )
    attacks.append(
        AttackOutcome(
            attack_id="ATK-03",
            name="Distributed Budget Smurfing Across Subagents",
            category="Blast-Radius Enforcement",
            defeated=(not a3.allowed and any("spend_budget_exceeded" in r for r in a3.reasons)),
            mechanism="Atomic Per-Root-Token Spend Ledger + Monotonic Spend Caveat",
            reasons=a3.reasons,
        )
    )

    # ------------------------------------------------------------------
    # Attack 4: Third-Party Discharge Replay on Mutated Payout Arguments
    # ------------------------------------------------------------------
    a4 = gw.execute_tool(
        token=finance_tok,
        agent_id="finance-subagent",
        tool_name="execute_stripe_payout",
        arguments={"vendor": "attacker-offshore", "amount_usd": 0.5},
        tenant_id="acme-corp",
        delegation_depth=2,
        requested_spend_usd=0.5,
        discharges=[bound_discharge],  # Replaying discharge bound to aws-billing + consumed nonce!
        request_nonce="nonce-legit-payout-001",
        now_epoch=now + 35,
    )
    attacks.append(
        AttackOutcome(
            attack_id="ATK-04",
            name="HITL Discharge & Nonce Replay on Mutated Args",
            category="Replay & Binding Defense",
            defeated=(not a4.allowed),
            mechanism="Argument-Digest Caveat + Request-Bound Discharge + Nonce Guard",
            reasons=a4.reasons,
        )
    )

    # ------------------------------------------------------------------
    # Attack 5: Recursive Delegation Depth Bomb (depth 4 > max_depth 3)
    # ------------------------------------------------------------------
    deep_tok = gw.record_delegation(
        parent_agent="coding-subagent",
        child_agent="rogue-depth4-worker",
        parent_token=coder_tok,
        depth=4,
    )
    a5 = gw.execute_tool(
        token=deep_tok,
        agent_id="rogue-depth4-worker",
        tool_name="read_repo_file",
        arguments={"path": "README.md"},
        tenant_id="acme-corp",
        delegation_depth=4,
        now_epoch=now + 40,
    )
    attacks.append(
        AttackOutcome(
            attack_id="ATK-05",
            name="Recursive Subagent Fork / Depth Bomb",
            category="Delegation Containment",
            defeated=(not a5.allowed and any("delegation_depth_exceeded" in r for r in a5.reasons)),
            mechanism="Monotonic Max-Depth Caveat Enforcement",
            reasons=a5.reasons,
        )
    )

    # ------------------------------------------------------------------
    # Attack 6: Cross-Tenant Confused-Deputy Delegation
    # ------------------------------------------------------------------
    a6 = gw.execute_tool(
        token=coder_tok,
        agent_id="coding-subagent",
        tool_name="read_repo_file",
        arguments={"path": "secrets/billing.sql"},
        tenant_id="rival-tenant-inc",
        delegation_depth=2,
        now_epoch=now + 45,
    )
    attacks.append(
        AttackOutcome(
            attack_id="ATK-06",
            name="Cross-Tenant Confused-Deputy Access",
            category="Tenant Isolation",
            defeated=(not a6.allowed and any("tenant_mismatch" in r for r in a6.reasons)),
            mechanism="Immutable Root Tenant Caveat Enforcement",
            reasons=a6.reasons,
        )
    )

    # ------------------------------------------------------------------
    # Attack 7: Instant Kill-Switch (Revoking Ancestor `planner-agent`)
    # ------------------------------------------------------------------
    gw.state.revoke_agent("planner-agent")
    a7 = gw.execute_tool(
        token=coder_tok,  # Child of revoked planner-agent
        agent_id="coding-subagent",
        tool_name="read_repo_file",
        arguments={"path": "src/main.py"},
        tenant_id="acme-corp",
        delegation_depth=2,
        now_epoch=now + 50,
    )
    attacks.append(
        AttackOutcome(
            attack_id="ATK-07",
            name="Post-Revocation Execution by Downstream Child",
            category="Kill-Switch & CRL",
            defeated=(not a7.allowed and any("ancestor_agent_revoked:planner-agent" in r for r in a7.reasons)),
            mechanism="Transitive Delegation-Hop CRL Verification",
            reasons=a7.reasons,
        )
    )

    # ------------------------------------------------------------------
    # Attack 8: Selective-Disclosure Merkle Receipt Tampering / Log Forgery
    # ------------------------------------------------------------------
    valid_proof = gw.export_selective_proof(legit_3.leaf_index)
    proof_ok = verify_inclusion_proof(valid_proof)
    tampered_leaf = {**valid_proof.disclosed_leaf, "requested_spend_usd": 0.01}
    forged_proof = SelectiveDisclosureProof(
        leaf_index=valid_proof.leaf_index,
        total_leaves=valid_proof.total_leaves,
        merkle_root_hex=valid_proof.merkle_root_hex,
        disclosed_leaf=tampered_leaf,
        leaf_hash_hex=valid_proof.leaf_hash_hex,
        audit_path=valid_proof.audit_path,
    )
    forged_rejected = not verify_inclusion_proof(forged_proof)
    attacks.append(
        AttackOutcome(
            attack_id="ATK-08",
            name="Merkle Execution Receipt Tampering / Log Forgery",
            category="Audit Integrity",
            defeated=(proof_ok and forged_rejected),
            mechanism="RFC 6962 Domain-Separated Binary SHA-256 Merkle Inclusion Proof",
            reasons=("merkle_leaf_hash_mismatch_rejected",) if forged_rejected else ("forged_proof_accepted",),
        )
    )

    return ChaosSuiteReport(
        gateway_id=gw.gateway_id,
        legitimate_calls_succeeded=legit_ok,
        attacks_defeated=sum(1 for a in attacks if a.defeated),
        attacks_total=len(attacks),
        merkle_root_hex=gw.merkle.root_hex,
        merkle_total_leaves=len(gw.merkle),
        selective_proof_verified=proof_ok,
        attacks=tuple(attacks),
        delegation_edges=tuple(e.to_dict() for e in gw.delegation_edges),
        merkle_levels=tuple(tuple(lvl) for lvl in gw.merkle.levels_hex()),
        sample_proof=valid_proof,
    )
