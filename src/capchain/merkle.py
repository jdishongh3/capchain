"""
RFC 6962 Domain-Separated Binary SHA-256 Merkle Tree & Selective-Disclosure Receipts.

Provides tamper-evident multi-agent execution receipts where an external auditor or
compliance system can verify that a specific agent action occurred under valid attenuated
authority using an O(log N) Merkle Inclusion Proof—WITHOUT revealing sibling leaves
(proprietary prompts, PII, or confidential tool outputs).

Domain Separation (RFC 6962 §2.1 — defeats second-preimage attacks):
    Leaf hash:     SHA256(0x00 || canonical_json(leaf))
    Internal node: SHA256(0x01 || left_bytes || right_bytes)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from capchain.crypto import canonical_json_bytes, ct_equal, sha256_bytes

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
EMPTY_ROOT_HEX = sha256_bytes(b"").hex()


def hash_leaf(leaf_obj: Any) -> bytes:
    return sha256_bytes(LEAF_PREFIX + canonical_json_bytes(leaf_obj))


def hash_node(left: bytes, right: bytes) -> bytes:
    return sha256_bytes(NODE_PREFIX + left + right)


@dataclass(frozen=True)
class ProofStep:
    direction: str  # "L" (sibling is on the left) | "R" (sibling is on the right)
    sibling_hex: str

    def to_dict(self) -> dict[str, str]:
        return {"direction": self.direction, "sibling_hex": self.sibling_hex}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ProofStep:
        return cls(direction=str(raw["direction"]), sibling_hex=str(raw["sibling_hex"]))


@dataclass(frozen=True)
class SelectiveDisclosureProof:
    """
    Self-contained O(log N) Merkle Inclusion Proof disclosing ONLY one execution leaf
    while keeping all other swarm turns cryptographically redacted.
    """

    leaf_index: int
    total_leaves: int
    merkle_root_hex: str
    disclosed_leaf: dict[str, Any]
    leaf_hash_hex: str
    audit_path: tuple[ProofStep, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "leaf_index": self.leaf_index,
            "total_leaves": self.total_leaves,
            "merkle_root_hex": self.merkle_root_hex,
            "disclosed_leaf": self.disclosed_leaf,
            "leaf_hash_hex": self.leaf_hash_hex,
            "audit_path": [s.to_dict() for s in self.audit_path],
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SelectiveDisclosureProof:
        return cls(
            leaf_index=int(raw["leaf_index"]),
            total_leaves=int(raw["total_leaves"]),
            merkle_root_hex=str(raw["merkle_root_hex"]),
            disclosed_leaf=dict(raw["disclosed_leaf"]),
            leaf_hash_hex=str(raw["leaf_hash_hex"]),
            audit_path=tuple(ProofStep.from_dict(s) for s in raw.get("audit_path", ())),
        )


class MerkleReceiptTree:
    """Binary RFC 6962-style SHA-256 Merkle Tree over multi-agent execution records."""

    def __init__(self) -> None:
        self._leaves: list[dict[str, Any]] = []
        self._leaf_hashes: list[bytes] = []

    @property
    def leaves(self) -> list[dict[str, Any]]:
        return list(self._leaves)

    def __len__(self) -> int:
        return len(self._leaves)

    def append(self, leaf_record: dict[str, Any]) -> tuple[int, str]:
        idx = len(self._leaves)
        lh = hash_leaf(leaf_record)
        self._leaves.append(dict(leaf_record))
        self._leaf_hashes.append(lh)
        return idx, lh.hex()

    def _build_levels(self) -> list[list[bytes]]:
        if not self._leaf_hashes:
            return []
        levels: list[list[bytes]] = [list(self._leaf_hashes)]
        cur = levels[0]
        while len(cur) > 1:
            nxt: list[bytes] = []
            for i in range(0, len(cur), 2):
                if i + 1 < len(cur):
                    nxt.append(hash_node(cur[i], cur[i + 1]))
                else:
                    # Promote odd trailing node upward cleanly without duplication ambiguity
                    nxt.append(cur[i])
            levels.append(nxt)
            cur = nxt
        return levels

    @property
    def root_hex(self) -> str:
        levels = self._build_levels()
        if not levels:
            return EMPTY_ROOT_HEX
        return levels[-1][0].hex()

    def levels_hex(self) -> list[list[str]]:
        return [[h.hex() for h in lvl] for lvl in self._build_levels()]

    def export_inclusion_proof(self, leaf_index: int) -> SelectiveDisclosureProof:
        if not (0 <= leaf_index < len(self._leaves)):
            raise IndexError(f"leaf_index {leaf_index} out of range (size={len(self._leaves)})")
        levels = self._build_levels()
        audit_steps: list[ProofStep] = []
        idx = leaf_index

        for lvl in levels[:-1]:
            if idx % 2 == 0:
                if idx + 1 < len(lvl):
                    audit_steps.append(ProofStep(direction="R", sibling_hex=lvl[idx + 1].hex()))
            else:
                audit_steps.append(ProofStep(direction="L", sibling_hex=lvl[idx - 1].hex()))
            idx //= 2

        return SelectiveDisclosureProof(
            leaf_index=leaf_index,
            total_leaves=len(self._leaves),
            merkle_root_hex=levels[-1][0].hex(),
            disclosed_leaf=dict(self._leaves[leaf_index]),
            leaf_hash_hex=self._leaf_hashes[leaf_index].hex(),
            audit_path=tuple(audit_steps),
        )


def verify_inclusion_proof(proof: SelectiveDisclosureProof) -> bool:
    """
    Independently verify a `SelectiveDisclosureProof` against `proof.merkle_root_hex`.
    Requires ZERO access to any other leaf in the multi-agent execution tree.
    """
    computed_leaf = hash_leaf(proof.disclosed_leaf)
    if not ct_equal(computed_leaf, bytes.fromhex(proof.leaf_hash_hex)):
        return False

    cur = computed_leaf
    for step in proof.audit_path:
        sib = bytes.fromhex(step.sibling_hex)
        if step.direction == "R":
            cur = hash_node(cur, sib)
        elif step.direction == "L":
            cur = hash_node(sib, cur)
        else:
            return False

    return ct_equal(cur, bytes.fromhex(proof.merkle_root_hex))
