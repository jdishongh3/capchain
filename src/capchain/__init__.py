"""
capchain: Cryptographic Capability Attenuation (NDSS 2014 Macaroons + Third-Party Discharges),
Anti-Taint-Laundering Multi-Agent Delegation & RFC 6962 Merkle Selective-Disclosure Receipts.

Author: Jacob William Dishongh (@jdishongh3)
Repository: https://github.com/jdishongh3/capchain
"""

from capchain.attacks import AttackOutcome, ChaosSuiteReport, run_8_attack_chaos_suite
from capchain.ledger import CapabilityStateLedger
from capchain.macaroon import (
    CapabilityMacaroon,
    Caveat,
    EffectiveConstraints,
    IntegrityLevel,
    VerificationContext,
    VerificationResult,
    fold_effective_constraints,
    issue_third_party_discharge,
    verify_capability,
)
from capchain.merkle import (
    MerkleReceiptTree,
    ProofStep,
    SelectiveDisclosureProof,
    hash_leaf,
    hash_node,
    verify_inclusion_proof,
)
from capchain.report import render_chaos_html_report, write_chaos_html_report
from capchain.swarm import DelegationEdge, ExecutionReceipt, SwarmExecutionGateway

__all__ = [
    "AttackOutcome",
    "CapabilityMacaroon",
    "CapabilityStateLedger",
    "Caveat",
    "ChaosSuiteReport",
    "DelegationEdge",
    "EffectiveConstraints",
    "ExecutionReceipt",
    "IntegrityLevel",
    "MerkleReceiptTree",
    "ProofStep",
    "SelectiveDisclosureProof",
    "SwarmExecutionGateway",
    "VerificationContext",
    "VerificationResult",
    "fold_effective_constraints",
    "hash_leaf",
    "hash_node",
    "issue_third_party_discharge",
    "render_chaos_html_report",
    "run_8_attack_chaos_suite",
    "verify_capability",
    "verify_inclusion_proof",
    "write_chaos_html_report",
]

__version__ = "0.1.0"
