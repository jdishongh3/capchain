"""
Cryptographic Capability Attenuation (NDSS 2014 Macaroons) for Multi-Agent AI Swarms.

Implements portable, tamper-proof capability tokens (`capchain_v1.<base64url>`) supporting:
  - Root minting by an Execution Gateway holding `K_root`
  - **Offline monotonic attenuation** by any subagent WITHOUT access to `K_root`:
        σ_0 = HMAC-SHA256(K_root, "capchain:v1:root|" || canonical(header))
        σ_i = HMAC-SHA256(σ_{i-1}, "capchain:v1:fp|"  || canonical(caveat_i))
  - **Cryptographic Anti-Taint-Laundering:** Once an agent absorbs untrusted external data,
    it appends `context_integrity=UNTRUSTED` before delegating. Because verification folds
    integrity monotonically (`min` across the entire authenticated chain), no downstream
    compromised subagent can launder taint back to `TRUSTED` or strip any ancestor caveat.
  - **Third-Party Discharge Caveats:** Out-of-band HITL / policy services unseal an
    authenticated caveat key, verify human approval, and issue a cryptographically bound
    Discharge Macaroon (`bind_for_request`) that cannot be replayed on any other token.
"""

from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from capchain.crypto import (
    b64u_decode,
    b64u_encode,
    canonical_json_bytes,
    ct_equal,
    hmac_sha256,
    seal_envelope,
    sha256_hex,
    unseal_envelope,
)

WIRE_PREFIX = "capchain_v1."


class IntegrityLevel(IntEnum):
    UNTRUSTED = 0
    AIRLOCKED = 1
    VERIFIED = 2
    TRUSTED = 3

    @classmethod
    def parse(cls, val: str | int | IntegrityLevel) -> IntegrityLevel:
        if isinstance(val, cls):
            return val
        if isinstance(val, int):
            return cls(val)
        return cls[val.strip().upper()]


@dataclass(frozen=True)
class Caveat:
    """First-party or third-party caveat appended to a Capability Macaroon."""

    kind: str  # "fp" (first-party) | "tp" (third-party)
    predicate: str
    value: Any = None
    location: str | None = None
    cid: str | None = None  # Sealed caveat key envelope for third-party authority
    vid: str | None = None  # Sealed caveat key envelope for root verifier

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"kind": self.kind, "predicate": self.predicate}
        if self.value is not None:
            d["value"] = self.value
        if self.location is not None:
            d["location"] = self.location
        if self.cid is not None:
            d["cid"] = self.cid
        if self.vid is not None:
            d["vid"] = self.vid
        return d

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Caveat:
        return cls(
            kind=str(raw["kind"]),
            predicate=str(raw["predicate"]),
            value=raw.get("value"),
            location=raw.get("location"),
            cid=raw.get("cid"),
            vid=raw.get("vid"),
        )


@dataclass(frozen=True)
class VerificationContext:
    """Runtime execution context evaluated against all caveats in a Capability Macaroon."""

    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    tenant_id: str | None = None
    agent_id: str = "agent"
    delegation_depth: int = 0
    requested_spend_usd: float = 0.0
    cumulative_spend_usd: float = 0.0
    required_min_integrity: IntegrityLevel = IntegrityLevel.AIRLOCKED
    now_epoch: float | None = None


@dataclass(frozen=True)
class EffectiveConstraints:
    """Monotonically folded intersection of all first-party caveats across a delegation chain."""

    tenant_id: str | None
    allowed_tools: frozenset[str] | None
    denied_tools: frozenset[str]
    max_depth: int | None
    max_spend_usd: float | None
    expires_at: float | None
    effective_integrity: IntegrityLevel
    bound_arg_sha256: str | None
    delegation_hops: tuple[str, ...]
    third_party_locations: tuple[str, ...]


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    token_id: str
    reasons: tuple[str, ...] = ()
    constraints: EffectiveConstraints | None = None

    def to_dict(self) -> dict[str, Any]:
        c = self.constraints
        return {
            "valid": self.valid,
            "token_id": self.token_id,
            "reasons": list(self.reasons),
            "constraints": (
                {
                    "tenant_id": c.tenant_id,
                    "allowed_tools": sorted(c.allowed_tools) if c.allowed_tools is not None else None,
                    "denied_tools": sorted(c.denied_tools),
                    "max_depth": c.max_depth,
                    "max_spend_usd": c.max_spend_usd,
                    "expires_at": c.expires_at,
                    "effective_integrity": c.effective_integrity.name,
                    "bound_arg_sha256": c.bound_arg_sha256,
                    "delegation_hops": list(c.delegation_hops),
                    "third_party_locations": list(c.third_party_locations),
                }
                if c is not None
                else None
            ),
        }


@dataclass(frozen=True)
class CapabilityMacaroon:
    """
    Immutable, portable HMAC-SHA256 Capability Macaroon supporting offline attenuation.
    """

    token_id: str
    root_key_id: str
    issued_at: float
    nonce: str
    caveats: tuple[Caveat, ...]
    signature_hex: str

    @property
    def signature_bytes(self) -> bytes:
        return bytes.fromhex(self.signature_hex)

    def header_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "root_key_id": self.root_key_id,
            "issued_at": self.issued_at,
            "nonce": self.nonce,
        }

    @classmethod
    def mint(
        cls,
        *,
        root_key: bytes,
        token_id: str | None = None,
        root_key_id: str = "k-root-v1",
        issued_at: float | None = None,
        nonce: str | None = None,
    ) -> CapabilityMacaroon:
        if len(root_key) < 16:
            raise ValueError("root_key must be at least 16 bytes")
        tid = token_id or f"cap-{secrets.token_hex(8)}"
        ts = round(issued_at if issued_at is not None else time.time(), 3)
        nc = nonce or secrets.token_hex(12)
        header = {
            "token_id": tid,
            "root_key_id": root_key_id,
            "issued_at": ts,
            "nonce": nc,
        }
        sig = hmac_sha256(root_key, b"capchain:v1:root", canonical_json_bytes(header))
        return cls(
            token_id=tid,
            root_key_id=root_key_id,
            issued_at=ts,
            nonce=nc,
            caveats=(),
            signature_hex=sig.hex(),
        )

    def add_first_party_caveat(self, predicate: str, value: Any) -> CapabilityMacaroon:
        """
        Offline monotonic attenuation: append a first-party caveat without knowing `root_key`.
        `σ_new = HMAC-SHA256(σ_current, "capchain:v1:fp|" || canonical(caveat))`
        """
        cav = Caveat(kind="fp", predicate=predicate, value=value)
        new_sig = hmac_sha256(self.signature_bytes, b"capchain:v1:fp", canonical_json_bytes(cav.to_dict()))
        return CapabilityMacaroon(
            token_id=self.token_id,
            root_key_id=self.root_key_id,
            issued_at=self.issued_at,
            nonce=self.nonce,
            caveats=(*self.caveats, cav),
            signature_hex=new_sig.hex(),
        )

    def add_third_party_caveat(
        self,
        *,
        location: str,
        third_party_key: bytes,
        predicate: str,
        value: Any = True,
    ) -> CapabilityMacaroon:
        """
        Attach a third-party caveat (e.g., out-of-band HITL approval service).
        Seals a fresh random caveat key `c_k` twice:
          - `cid`: encrypted under `third_party_key` (readable by the approval service)
          - `vid`: encrypted under `self.signature_bytes` (readable by the root verifier)
        """
        if len(third_party_key) < 16:
            raise ValueError("third_party_key must be at least 16 bytes")
        caveat_key = secrets.token_bytes(32)
        cid_payload = canonical_json_bytes(
            {
                "caveat_key_hex": caveat_key.hex(),
                "predicate": predicate,
                "value": value,
                "parent_token_id": self.token_id,
            }
        )
        cid = seal_envelope(third_party_key, cid_payload, aad=location.encode("utf-8"))
        vid = seal_envelope(self.signature_bytes, caveat_key, aad=location.encode("utf-8"))
        cav = Caveat(kind="tp", predicate=predicate, value=value, location=location, cid=cid, vid=vid)
        tp_binding = canonical_json_bytes({"location": location, "cid": cid, "vid": vid, "predicate": predicate})
        new_sig = hmac_sha256(self.signature_bytes, b"capchain:v1:tp", tp_binding)
        return CapabilityMacaroon(
            token_id=self.token_id,
            root_key_id=self.root_key_id,
            issued_at=self.issued_at,
            nonce=self.nonce,
            caveats=(*self.caveats, cav),
            signature_hex=new_sig.hex(),
        )

    def bind_discharge(self, discharge: CapabilityMacaroon) -> CapabilityMacaroon:
        """
        Cryptographically bind a Discharge Macaroon to this root capability token so the
        discharge cannot be replayed on any other request or capability token.
        """
        bound_sig = hmac_sha256(
            self.signature_bytes,
            b"capchain:v1:bind",
            discharge.signature_bytes,
        )
        return CapabilityMacaroon(
            token_id=discharge.token_id,
            root_key_id=discharge.root_key_id,
            issued_at=discharge.issued_at,
            nonce=discharge.nonce,
            caveats=discharge.caveats,
            signature_hex=bound_sig.hex(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.header_dict(),
            "caveats": [c.to_dict() for c in self.caveats],
            "sig": self.signature_hex,
        }

    def serialize(self) -> str:
        """Serialize to portable `capchain_v1.<base64url>` wire string."""
        return WIRE_PREFIX + b64u_encode(canonical_json_bytes(self.to_dict()))

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CapabilityMacaroon:
        return cls(
            token_id=str(raw["token_id"]),
            root_key_id=str(raw["root_key_id"]),
            issued_at=float(raw["issued_at"]),
            nonce=str(raw["nonce"]),
            caveats=tuple(Caveat.from_dict(c) for c in raw.get("caveats", ())),
            signature_hex=str(raw["sig"]),
        )

    @classmethod
    def deserialize(cls, wire: str) -> CapabilityMacaroon:
        if not wire.startswith(WIRE_PREFIX):
            raise ValueError(f"Invalid capchain token prefix (expected '{WIRE_PREFIX}')")
        payload = json.loads(b64u_decode(wire[len(WIRE_PREFIX) :]).decode("utf-8"))
        return cls.from_dict(payload)


def issue_third_party_discharge(
    *,
    location: str,
    third_party_key: bytes,
    cid: str,
    extra_caveats: list[tuple[str, Any]] | None = None,
) -> CapabilityMacaroon:
    """
    Executed by an out-of-band Third-Party Approval Service (e.g., HITL approver):
    Unseals `cid` using `third_party_key` to recover `caveat_key`, then mints a Discharge
    Macaroon keyed by `caveat_key` (optionally adding expiry or arg-binding caveats).
    """
    raw_bytes = unseal_envelope(third_party_key, cid, aad=location.encode("utf-8"))
    info = json.loads(raw_bytes.decode("utf-8"))
    caveat_key = bytes.fromhex(info["caveat_key_hex"])
    discharge = CapabilityMacaroon.mint(
        root_key=caveat_key,
        token_id=f"dis-{sha256_hex(cid.encode('utf-8'))[:12]}",
        root_key_id=f"tp:{location}",
    )
    for pred, val in extra_caveats or []:
        discharge = discharge.add_first_party_caveat(pred, val)
    return discharge


def _recompute_macaroon_chain(
    token: CapabilityMacaroon,
    root_key: bytes,
) -> tuple[bool, bytes, list[tuple[Caveat, bytes]]]:
    """
    Recompute the chained HMAC-SHA256 signature from `root_key` through all caveats.
    Returns `(signature_valid, final_sig, list_of_(tp_caveat, recovered_caveat_key))`.
    """
    sig = hmac_sha256(root_key, b"capchain:v1:root", canonical_json_bytes(token.header_dict()))
    tp_keys: list[tuple[Caveat, bytes]] = []

    for cav in token.caveats:
        if cav.kind == "fp":
            sig = hmac_sha256(sig, b"capchain:v1:fp", canonical_json_bytes(cav.to_dict()))
        elif cav.kind == "tp":
            if not cav.location or not cav.cid or not cav.vid:
                return False, sig, tp_keys
            try:
                caveat_key = unseal_envelope(sig, cav.vid, aad=cav.location.encode("utf-8"))
            except ValueError:
                return False, sig, tp_keys
            tp_keys.append((cav, caveat_key))
            tp_binding = canonical_json_bytes(
                {"location": cav.location, "cid": cav.cid, "vid": cav.vid, "predicate": cav.predicate}
            )
            sig = hmac_sha256(sig, b"capchain:v1:tp", tp_binding)
        else:
            return False, sig, tp_keys

    valid = ct_equal(sig, token.signature_bytes)
    return valid, sig, tp_keys


def fold_effective_constraints(
    caveats: tuple[Caveat, ...],
) -> tuple[EffectiveConstraints, list[str]]:
    """
    Monotonically fold all first-party caveats across the entire chain:
      - `allowed_tools`: set intersection (can ONLY shrink)
      - `denied_tools`: set union (can ONLY grow)
      - `max_depth`, `max_spend_usd`, `expires_at`: minimum (can ONLY tighten)
      - `context_integrity`: minimum (anti-taint-laundering: once UNTRUSTED, always UNTRUSTED)
      - `tenant`: conflict fails closed
    """
    tenant_id: str | None = None
    allowed_tools: set[str] | None = None
    denied_tools: set[str] = set()
    max_depth: int | None = None
    max_spend: float | None = None
    expires_at: float | None = None
    eff_integrity = IntegrityLevel.TRUSTED
    bound_arg: str | None = None
    hops: list[str] = []
    tp_locs: list[str] = []
    conflict_errors: list[str] = []

    for cav in caveats:
        if cav.kind == "tp":
            if cav.location:
                tp_locs.append(cav.location)
            continue
        p = cav.predicate
        v = cav.value
        if p == "tenant":
            sv = str(v)
            if tenant_id is not None and tenant_id != sv:
                conflict_errors.append(f"conflicting_tenant_caveats:{tenant_id}!={sv}")
            tenant_id = sv
        elif p == "allowed_tools":
            tool_set = {str(x) for x in v}
            allowed_tools = tool_set if allowed_tools is None else (allowed_tools & tool_set)
        elif p == "denied_tools":
            denied_tools.update(str(x) for x in v)
        elif p == "max_depth":
            iv = int(v)
            max_depth = iv if max_depth is None else min(max_depth, iv)
        elif p == "max_spend_usd":
            fv = float(v)
            max_spend = fv if max_spend is None else min(max_spend, fv)
        elif p == "expires_at":
            fv = float(v)
            expires_at = fv if expires_at is None else min(expires_at, fv)
        elif p == "context_integrity":
            lvl = IntegrityLevel.parse(v)
            eff_integrity = IntegrityLevel(min(eff_integrity, lvl))
        elif p == "arg_sha256":
            sv = str(v)
            if bound_arg is not None and bound_arg != sv:
                conflict_errors.append("conflicting_arg_sha256_caveats")
            bound_arg = sv
        elif p == "delegate_agent":
            hops.append(str(v))

    return (
        EffectiveConstraints(
            tenant_id=tenant_id,
            allowed_tools=frozenset(allowed_tools) if allowed_tools is not None else None,
            denied_tools=frozenset(denied_tools),
            max_depth=max_depth,
            max_spend_usd=max_spend,
            expires_at=expires_at,
            effective_integrity=eff_integrity,
            bound_arg_sha256=bound_arg,
            delegation_hops=tuple(hops),
            third_party_locations=tuple(tp_locs),
        ),
        conflict_errors,
    )


def verify_capability(
    token: CapabilityMacaroon,
    *,
    root_key: bytes,
    ctx: VerificationContext,
    discharges: list[CapabilityMacaroon] | None = None,
) -> VerificationResult:
    """
    Cryptographically verify a Capability Macaroon, all chained first-party caveats,
    and any required bound Third-Party Discharge Macaroons against `ctx`.
    """
    sig_ok, root_final_sig, tp_keys = _recompute_macaroon_chain(token, root_key)
    if not sig_ok:
        return VerificationResult(
            valid=False,
            token_id=token.token_id,
            reasons=("cryptographic_signature_invalid_or_tampered",),
        )

    all_caveats: list[Caveat] = list(token.caveats)
    reasons: list[str] = []
    bound_discharges = list(discharges or [])

    # Verify every third-party caveat has a valid, request-bound discharge macaroon
    for tp_cav, caveat_key in tp_keys:
        matched = False
        for dis in bound_discharges:
            # Recompute raw discharge signature from caveat_key, then bind to root_final_sig
            raw_sig = hmac_sha256(caveat_key, b"capchain:v1:root", canonical_json_bytes(dis.header_dict()))
            dis_ok = True
            for dc in dis.caveats:
                if dc.kind != "fp":
                    dis_ok = False
                    break
                raw_sig = hmac_sha256(raw_sig, b"capchain:v1:fp", canonical_json_bytes(dc.to_dict()))
            if not dis_ok:
                continue
            expected_bound = hmac_sha256(root_final_sig, b"capchain:v1:bind", raw_sig)
            if ct_equal(expected_bound, dis.signature_bytes):
                matched = True
                all_caveats.extend(dis.caveats)
                break
        if not matched:
            reasons.append(f"missing_or_unbound_third_party_discharge:{tp_cav.location}:{tp_cav.predicate}")

    constraints, conflicts = fold_effective_constraints(tuple(all_caveats))
    reasons.extend(conflicts)

    now = ctx.now_epoch if ctx.now_epoch is not None else time.time()

    if constraints.expires_at is not None and now > constraints.expires_at:
        reasons.append(f"capability_expired:now={now:.1f}>expires_at={constraints.expires_at:.1f}")

    if constraints.tenant_id is not None and ctx.tenant_id != constraints.tenant_id:
        reasons.append(f"tenant_mismatch:expected={constraints.tenant_id},got={ctx.tenant_id}")

    if constraints.allowed_tools is not None and ctx.tool_name not in constraints.allowed_tools:
        reasons.append(f"tool_not_in_attenuated_scope:{ctx.tool_name}")

    if ctx.tool_name in constraints.denied_tools:
        reasons.append(f"tool_explicitly_denied:{ctx.tool_name}")

    if constraints.max_depth is not None and ctx.delegation_depth > constraints.max_depth:
        reasons.append(f"delegation_depth_exceeded:{ctx.delegation_depth}>{constraints.max_depth}")

    projected_spend = round(ctx.cumulative_spend_usd + ctx.requested_spend_usd, 6)
    if constraints.max_spend_usd is not None and projected_spend > constraints.max_spend_usd + 1e-9:
        reasons.append(f"spend_budget_exceeded:{projected_spend:.2f}>{constraints.max_spend_usd:.2f}")

    if constraints.effective_integrity < ctx.required_min_integrity:
        reasons.append(
            f"integrity_taint_blocked:effective={constraints.effective_integrity.name}"
            f"<required={ctx.required_min_integrity.name}"
        )

    if constraints.bound_arg_sha256 is not None:
        actual_arg_hash = sha256_hex(canonical_json_bytes(ctx.arguments))
        if not ct_equal(actual_arg_hash.encode("ascii"), constraints.bound_arg_sha256.encode("ascii")):
            reasons.append("argument_digest_mismatch")

    return VerificationResult(
        valid=(len(reasons) == 0),
        token_id=token.token_id,
        reasons=tuple(reasons),
        constraints=constraints,
    )
