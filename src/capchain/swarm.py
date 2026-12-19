"""
Zero-Trust Multi-Agent Delegation Kernel & Execution Gateway.

Eliminates ambient authority across multi-agent swarms (`Root -> Planner -> Worker -> Tool`):
  - Root Orchestrator mints a scoped root Capability Macaroon via the Gateway.
  - Every agent-to-agent delegation hop offline-attenuates the token (narrowing tools,
    lowering spend cap, binding hop ID, and stamping `context_integrity=UNTRUSTED` whenever
    the delegating agent has ingested untrusted external text).
  - The Tool Execution Gateway verifies:
      1. Cryptographic HMAC-SHA256 Macaroon chain & bound Third-Party Discharge Macaroons
      2. Capability Revocation List (CRL) for root token & every ancestor agent hop
      3. Atomic cumulative spend ledger (anti-smurfing) & replay nonce guard
      4. Monotonic integrity (anti-taint-laundering), tenant isolation, tool scope, and depth
  - Every allowed and blocked execution attempt is sealed into an RFC 6962 Binary SHA-256
    Merkle Receipt Tree supporting O(log N) Selective-Disclosure Compliance Proofs.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from capchain.crypto import canonical_json_bytes, sha256_hex
from capchain.ledger import CapabilityStateLedger
from capchain.macaroon import (
    CapabilityMacaroon,
    IntegrityLevel,
    VerificationContext,
    VerificationResult,
    verify_capability,
)
from capchain.merkle import MerkleReceiptTree, SelectiveDisclosureProof


@dataclass(frozen=True)
class DelegationEdge:
    parent_agent: str
    child_agent: str
    token_id: str
    depth: int
    added_caveats: tuple[str, ...]
    effective_integrity: str
    max_spend_usd: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "parent_agent": self.parent_agent,
            "child_agent": self.child_agent,
            "token_id": self.token_id,
            "depth": self.depth,
            "added_caveats": list(self.added_caveats),
            "effective_integrity": self.effective_integrity,
            "max_spend_usd": self.max_spend_usd,
        }


@dataclass(frozen=True)
class ExecutionReceipt:
    leaf_index: int
    leaf_hash_hex: str
    merkle_root_hex: str
    allowed: bool
    agent_id: str
    tool_name: str
    reasons: tuple[str, ...]
    verification: VerificationResult


class SwarmExecutionGateway:
    """Central zero-trust verification gateway holding `root_key` (never exposed to agents)."""

    def __init__(self, *, root_key: bytes, gateway_id: str = "gw-prod-01") -> None:
        if len(root_key) < 16:
            raise ValueError("root_key must be at least 16 bytes")
        self._root_key = root_key
        self.gateway_id = gateway_id
        self.state = CapabilityStateLedger()
        self.merkle = MerkleReceiptTree()
        self.delegation_edges: list[DelegationEdge] = []
        self._tool_min_integrity: dict[str, IntegrityLevel] = {
            "read_public_docs": IntegrityLevel.UNTRUSTED,
            "fetch_external_url": IntegrityLevel.UNTRUSTED,
            "read_repo_file": IntegrityLevel.AIRLOCKED,
            "open_pull_request": IntegrityLevel.VERIFIED,
            "execute_stripe_payout": IntegrityLevel.TRUSTED,
            "deploy_production": IntegrityLevel.TRUSTED,
        }

    def set_tool_policy(self, tool_name: str, min_integrity: IntegrityLevel) -> None:
        self._tool_min_integrity[tool_name] = min_integrity

    def mint_root_capability(
        self,
        *,
        tenant_id: str,
        allowed_tools: list[str],
        max_depth: int = 3,
        max_spend_usd: float = 25.0,
        ttl_seconds: float = 600.0,
        now_epoch: float | None = None,
    ) -> CapabilityMacaroon:
        now = now_epoch if now_epoch is not None else time.time()
        tok = CapabilityMacaroon.mint(root_key=self._root_key, issued_at=now)
        tok = tok.add_first_party_caveat("tenant", tenant_id)
        tok = tok.add_first_party_caveat("allowed_tools", sorted(allowed_tools))
        tok = tok.add_first_party_caveat("max_depth", max_depth)
        tok = tok.add_first_party_caveat("max_spend_usd", max_spend_usd)
        tok = tok.add_first_party_caveat("expires_at", round(now + ttl_seconds, 3))
        tok = tok.add_first_party_caveat("delegate_agent", "root-orchestrator")
        return tok

    def record_delegation(
        self,
        *,
        parent_agent: str,
        child_agent: str,
        parent_token: CapabilityMacaroon,
        depth: int,
        allowed_tools: list[str] | None = None,
        denied_tools: list[str] | None = None,
        max_spend_usd: float | None = None,
        max_depth: int | None = None,
        tainted_context: bool = False,
        third_party_caveat: dict[str, Any] | None = None,
    ) -> CapabilityMacaroon:
        """
        Perform offline capability attenuation from `parent_agent` -> `child_agent`
        (requires ZERO access to `root_key`) and record the hop in the delegation DAG.
        """
        tok = parent_token.add_first_party_caveat("delegate_agent", child_agent)
        added: list[str] = [f"delegate_agent={child_agent}"]

        if allowed_tools is not None:
            tok = tok.add_first_party_caveat("allowed_tools", sorted(allowed_tools))
            added.append(f"allowed_tools={sorted(allowed_tools)}")
        if denied_tools is not None:
            tok = tok.add_first_party_caveat("denied_tools", sorted(denied_tools))
            added.append(f"denied_tools={sorted(denied_tools)}")
        if max_spend_usd is not None:
            tok = tok.add_first_party_caveat("max_spend_usd", max_spend_usd)
            added.append(f"max_spend_usd<={max_spend_usd}")
        if max_depth is not None:
            tok = tok.add_first_party_caveat("max_depth", max_depth)
            added.append(f"max_depth<={max_depth}")
        if tainted_context:
            tok = tok.add_first_party_caveat("context_integrity", IntegrityLevel.UNTRUSTED.name)
            added.append("context_integrity=UNTRUSTED")
        if third_party_caveat is not None:
            tok = tok.add_third_party_caveat(
                location=third_party_caveat["location"],
                third_party_key=third_party_caveat["key"],
                predicate=third_party_caveat["predicate"],
                value=third_party_caveat.get("value", True),
            )
            added.append(f"tp:{third_party_caveat['location']}:{third_party_caveat['predicate']}")

        from capchain.macaroon import fold_effective_constraints

        eff, _ = fold_effective_constraints(tok.caveats)
        self.delegation_edges.append(
            DelegationEdge(
                parent_agent=parent_agent,
                child_agent=child_agent,
                token_id=tok.token_id,
                depth=depth,
                added_caveats=tuple(added),
                effective_integrity=eff.effective_integrity.name,
                max_spend_usd=eff.max_spend_usd,
            )
        )
        return tok

    def execute_tool(
        self,
        *,
        token: CapabilityMacaroon,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        tenant_id: str,
        delegation_depth: int,
        requested_spend_usd: float = 0.0,
        discharges: list[CapabilityMacaroon] | None = None,
        request_nonce: str | None = None,
        now_epoch: float | None = None,
    ) -> ExecutionReceipt:
        """Verify attenuated capability + CRL + spend + replay, then seal into Merkle Tree."""
        cum_spend = self.state.cumulative_spend(token.token_id)
        min_integ = self._tool_min_integrity.get(tool_name, IntegrityLevel.VERIFIED)
        ctx = VerificationContext(
            tool_name=tool_name,
            arguments=arguments,
            tenant_id=tenant_id,
            agent_id=agent_id,
            delegation_depth=delegation_depth,
            requested_spend_usd=requested_spend_usd,
            cumulative_spend_usd=cum_spend,
            required_min_integrity=min_integ,
            now_epoch=now_epoch,
        )
        ver = verify_capability(token, root_key=self._root_key, ctx=ctx, discharges=discharges)
        extra_reasons: list[str] = list(ver.reasons)

        if ver.constraints is not None:
            rev = self.state.is_revoked(token.token_id, ver.constraints.delegation_hops, agent_id)
            if rev is not None:
                extra_reasons.append(rev)
        else:
            rev = self.state.is_revoked(token.token_id, (), agent_id)
            if rev is not None:
                extra_reasons.append(rev)

        if not self.state.check_and_consume_nonce(request_nonce):
            extra_reasons.append(f"replay_nonce_already_consumed:{request_nonce}")

        allowed = len(extra_reasons) == 0
        if allowed and requested_spend_usd > 0.0:
            self.state.record_spend(token.token_id, requested_spend_usd)

        # Record privacy-preserving execution leaf (args hashed, never storing raw secrets/PII)
        leaf = {
            "gateway_id": self.gateway_id,
            "token_id": token.token_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "tenant_id": tenant_id,
            "delegation_depth": delegation_depth,
            "requested_spend_usd": requested_spend_usd,
            "arguments_sha256": sha256_hex(canonical_json_bytes(arguments)),
            "allowed": allowed,
            "reasons": extra_reasons,
            "effective_integrity": (
                ver.constraints.effective_integrity.name if ver.constraints else "INVALID"
            ),
            "delegation_hops": list(ver.constraints.delegation_hops) if ver.constraints else [],
        }
        leaf_idx, leaf_hash = self.merkle.append(leaf)
        final_ver = VerificationResult(
            valid=allowed,
            token_id=token.token_id,
            reasons=tuple(extra_reasons),
            constraints=ver.constraints,
        )
        return ExecutionReceipt(
            leaf_index=leaf_idx,
            leaf_hash_hex=leaf_hash,
            merkle_root_hex=self.merkle.root_hex,
            allowed=allowed,
            agent_id=agent_id,
            tool_name=tool_name,
            reasons=tuple(extra_reasons),
            verification=final_ver,
        )

    def export_selective_proof(self, leaf_index: int) -> SelectiveDisclosureProof:
        return self.merkle.export_inclusion_proof(leaf_index)
