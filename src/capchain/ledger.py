"""
Atomic Multi-Agent Spend Ledger, Capability Revocation List (CRL) & Replay Nonce Guard.

Defeats distributed multi-agent abuse patterns that pure stateless tokens miss:
  - **Budget Smurfing:** Tracks cumulative spend per root capability `token_id` atomically
    across all delegated child subagents so splitting `$100` into twenty `$5` calls is caught.
  - **Instant Kill-Switch / Revocation (CRL):** Revoking either a root `token_id` or a
    compromised `agent_id` immediately invalidates every attenuated child capability downstream.
  - **One-Shot Discharge / Nonce Replay Protection:** Prevents reusing a bound execution nonce.
"""

from __future__ import annotations

import threading


class CapabilityStateLedger:
    """Thread-safe gateway state enforcing atomic spend caps, CRL revocation, and replay defense."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._spend_by_token: dict[str, float] = {}
        self._revoked_tokens: set[str] = set()
        self._revoked_agents: set[str] = set()
        self._consumed_nonces: set[str] = set()

    def cumulative_spend(self, token_id: str) -> float:
        with self._lock:
            return round(self._spend_by_token.get(token_id, 0.0), 6)

    def record_spend(self, token_id: str, amount_usd: float) -> float:
        with self._lock:
            new_total = round(self._spend_by_token.get(token_id, 0.0) + max(0.0, amount_usd), 6)
            self._spend_by_token[token_id] = new_total
            return new_total

    def revoke_token(self, token_id: str) -> None:
        with self._lock:
            self._revoked_tokens.add(token_id)

    def revoke_agent(self, agent_id: str) -> None:
        with self._lock:
            self._revoked_agents.add(agent_id)

    def is_revoked(self, token_id: str, delegation_hops: tuple[str, ...], active_agent: str) -> str | None:
        with self._lock:
            if token_id in self._revoked_tokens:
                return f"token_revoked:{token_id}"
            if active_agent in self._revoked_agents:
                return f"agent_revoked:{active_agent}"
            for hop in delegation_hops:
                if hop in self._revoked_agents:
                    return f"ancestor_agent_revoked:{hop}"
            return None

    def check_and_consume_nonce(self, request_nonce: str | None) -> bool:
        if not request_nonce:
            return True
        with self._lock:
            if request_nonce in self._consumed_nonces:
                return False
            self._consumed_nonces.add(request_nonce)
            return True
