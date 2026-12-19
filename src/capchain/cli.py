"""
Command-Line Interface for `capchain`.

Commands:
  mint          Mint a root HMAC-SHA256 Capability Macaroon (`capchain_v1.<b64url>`)
  attenuate     Offline-attenuate an existing capability token without knowing the root key
  inspect       Decode and inspect a portable capability token's caveats & effective constraints
  verify        Verify a capability token against an execution context and root key
  demo          Run the 8-attack multi-agent chaos suite, export Merkle proof & HTML/SVG report
  verify-proof  Independently verify a Selective-Disclosure RFC 6962 Merkle Inclusion Proof JSON
  bench         Measure real Macaroon attenuate + verify + Merkle proof latency in microseconds
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import time
from pathlib import Path
from typing import Any

from capchain.attacks import run_8_attack_chaos_suite
from capchain.macaroon import (
    CapabilityMacaroon,
    IntegrityLevel,
    VerificationContext,
    fold_effective_constraints,
    verify_capability,
)
from capchain.merkle import MerkleReceiptTree, SelectiveDisclosureProof, verify_inclusion_proof
from capchain.report import write_chaos_html_report

DEFAULT_KEY = "capchain-cli-default-root-key-32b!"


def _get_root_key() -> bytes:
    return os.environ.get("CAPCHAIN_ROOT_KEY", DEFAULT_KEY).encode("utf-8")


def run_benchmark(iterations: int = 1000) -> dict[str, Any]:
    root_key = b"capchain-benchmark-root-secret32!"
    now = time.time()
    base = CapabilityMacaroon.mint(root_key=root_key, issued_at=now)
    base = base.add_first_party_caveat("tenant", "acme-corp")
    base = base.add_first_party_caveat("allowed_tools", ["read_repo_file", "open_pull_request"])
    base = base.add_first_party_caveat("max_spend_usd", 20.0)
    base = base.add_first_party_caveat("max_depth", 3)
    base = base.add_first_party_caveat("expires_at", now + 600.0)

    attenuate_us: list[float] = []
    verify_us: list[float] = []
    ctx = VerificationContext(
        tool_name="read_repo_file",
        tenant_id="acme-corp",
        delegation_depth=2,
        requested_spend_usd=1.0,
        required_min_integrity=IntegrityLevel.AIRLOCKED,
        now_epoch=now + 10.0,
    )

    for i in range(iterations):
        t0 = time.perf_counter_ns()
        child = base.add_first_party_caveat("delegate_agent", f"worker-{i % 16}").add_first_party_caveat(
            "max_spend_usd", 5.0
        )
        t1 = time.perf_counter_ns()
        res = verify_capability(child, root_key=root_key, ctx=ctx)
        t2 = time.perf_counter_ns()
        assert res.valid
        attenuate_us.append((t1 - t0) / 1000.0)
        verify_us.append((t2 - t1) / 1000.0)

    # Also benchmark RFC 6962 Merkle proof generation + verification on a 64-leaf tree
    tree = MerkleReceiptTree()
    for i in range(64):
        tree.append({"seq": i, "tool": "read_repo_file", "ok": True})
    t3 = time.perf_counter_ns()
    proof = tree.export_inclusion_proof(37)
    assert verify_inclusion_proof(proof)
    merkle_us = round((time.perf_counter_ns() - t3) / 1000.0, 2)

    attenuate_us.sort()
    verify_us.sort()
    return {
        "iterations": iterations,
        "attenuate_2_caveats_p50_us": round(statistics.median(attenuate_us), 2),
        "attenuate_2_caveats_p95_us": round(attenuate_us[int(iterations * 0.95) - 1], 2),
        "verify_7_caveat_chain_p50_us": round(statistics.median(verify_us), 2),
        "verify_7_caveat_chain_p95_us": round(verify_us[int(iterations * 0.95) - 1], 2),
        "verify_throughput_ops_per_sec": round(1_000_000.0 / (sum(verify_us) / len(verify_us)), 1),
        "merkle_64_leaf_proof_and_verify_us": merkle_us,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="capchain",
        description="Cryptographic Capability Attenuation (Macaroons) & Merkle Receipts for Multi-Agent AI.",
    )
    sub = parser.add_subparsers(dest="command")

    p_mint = sub.add_parser("mint", help="Mint a root capability macaroon.")
    p_mint.add_argument("--tenant", required=True)
    p_mint.add_argument("--tools", required=True, help="Comma-separated allowed tool names.")
    p_mint.add_argument("--max-spend", type=float, default=20.0)
    p_mint.add_argument("--max-depth", type=int, default=3)
    p_mint.add_argument("--ttl", type=float, default=600.0)

    p_att = sub.add_parser("attenuate", help="Offline-attenuate a capability token without knowing root key.")
    p_att.add_argument("token", help="Serialized capchain_v1.<...> token.")
    p_att.add_argument("--agent", help="Delegate agent ID hop.")
    p_att.add_argument("--tools", help="Narrow allowed tools (comma-separated).")
    p_att.add_argument("--max-spend", type=float)
    p_att.add_argument("--max-depth", type=int)
    p_att.add_argument("--integrity", help="Stamp context_integrity (e.g. UNTRUSTED, AIRLOCKED).")

    p_ins = sub.add_parser("inspect", help="Inspect caveats and effective constraints of a token.")
    p_ins.add_argument("token")

    p_ver = sub.add_parser("verify", help="Cryptographically verify a token against an execution context.")
    p_ver.add_argument("token")
    p_ver.add_argument("--tool", required=True)
    p_ver.add_argument("--tenant", required=True)
    p_ver.add_argument("--depth", type=int, default=1)
    p_ver.add_argument("--spend", type=float, default=0.0)
    p_ver.add_argument("--min-integrity", default="AIRLOCKED")

    p_demo = sub.add_parser("demo", help="Run the 8-attack multi-agent cryptographic chaos suite.")
    p_demo.add_argument("--proof-out", help="Write sample Selective-Disclosure Merkle Proof JSON.")
    p_demo.add_argument("--report", help="Write interactive HTML/SVG chaos report.")

    p_vp = sub.add_parser("verify-proof", help="Verify a Selective-Disclosure RFC 6962 Merkle Proof JSON.")
    p_vp.add_argument("proof_file")

    p_bench = sub.add_parser("bench", help="Benchmark Macaroon attenuate/verify + Merkle proof latency.")
    p_bench.add_argument("--iterations", type=int, default=1000)

    args = parser.parse_args(argv)

    if args.command == "mint":
        now = time.time()
        tok = CapabilityMacaroon.mint(root_key=_get_root_key(), issued_at=now)
        tok = tok.add_first_party_caveat("tenant", args.tenant)
        tok = tok.add_first_party_caveat("allowed_tools", sorted(t.strip() for t in args.tools.split(",") if t.strip()))
        tok = tok.add_first_party_caveat("max_spend_usd", args.max_spend)
        tok = tok.add_first_party_caveat("max_depth", args.max_depth)
        tok = tok.add_first_party_caveat("expires_at", round(now + args.ttl, 3))
        print(json.dumps({"token_id": tok.token_id, "token": tok.serialize()}, indent=2))
        return 0

    if args.command == "attenuate":
        tok = CapabilityMacaroon.deserialize(args.token)
        if args.agent:
            tok = tok.add_first_party_caveat("delegate_agent", args.agent)
        if args.tools:
            tok = tok.add_first_party_caveat("allowed_tools", sorted(t.strip() for t in args.tools.split(",") if t.strip()))
        if args.max_spend is not None:
            tok = tok.add_first_party_caveat("max_spend_usd", args.max_spend)
        if args.max_depth is not None:
            tok = tok.add_first_party_caveat("max_depth", args.max_depth)
        if args.integrity:
            tok = tok.add_first_party_caveat("context_integrity", IntegrityLevel.parse(args.integrity).name)
        print(json.dumps({"token_id": tok.token_id, "caveat_count": len(tok.caveats), "token": tok.serialize()}, indent=2))
        return 0

    if args.command == "inspect":
        tok = CapabilityMacaroon.deserialize(args.token)
        eff, conflicts = fold_effective_constraints(tok.caveats)
        print(
            json.dumps(
                {
                    "token_id": tok.token_id,
                    "caveat_count": len(tok.caveats),
                    "signature_prefix": tok.signature_hex[:16] + "...",
                    "conflicts": conflicts,
                    "effective": {
                        "tenant_id": eff.tenant_id,
                        "allowed_tools": sorted(eff.allowed_tools) if eff.allowed_tools is not None else None,
                        "max_spend_usd": eff.max_spend_usd,
                        "max_depth": eff.max_depth,
                        "effective_integrity": eff.effective_integrity.name,
                        "delegation_hops": list(eff.delegation_hops),
                    },
                },
                indent=2,
            )
        )
        return 0

    if args.command == "verify":
        tok = CapabilityMacaroon.deserialize(args.token)
        ctx = VerificationContext(
            tool_name=args.tool,
            tenant_id=args.tenant,
            delegation_depth=args.depth,
            requested_spend_usd=args.spend,
            required_min_integrity=IntegrityLevel.parse(args.min_integrity),
        )
        res = verify_capability(tok, root_key=_get_root_key(), ctx=ctx)
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.valid else 2

    if args.command in (None, "demo"):
        rep = run_8_attack_chaos_suite()
        if getattr(args, "proof_out", None):
            p = Path(args.proof_out)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(rep.sample_proof.to_dict(), indent=2) + "\n", encoding="utf-8")
        if getattr(args, "report", None):
            write_chaos_html_report(rep, Path(args.report))
        print(json.dumps(rep.to_dict(), indent=2))
        return 0 if rep.all_passed else 1

    if args.command == "verify-proof":
        raw = json.loads(Path(args.proof_file).read_text(encoding="utf-8"))
        proof = SelectiveDisclosureProof.from_dict(raw)
        ok = verify_inclusion_proof(proof)
        print(
            json.dumps(
                {
                    "valid": ok,
                    "leaf_index": proof.leaf_index,
                    "total_leaves": proof.total_leaves,
                    "audit_path_steps": len(proof.audit_path),
                    "merkle_root_hex": proof.merkle_root_hex,
                    "disclosed_tool": proof.disclosed_leaf.get("tool_name"),
                },
                indent=2,
            )
        )
        return 0 if ok else 2

    if args.command == "bench":
        print(json.dumps(run_benchmark(iterations=args.iterations), indent=2))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
