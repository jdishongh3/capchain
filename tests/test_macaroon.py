import unittest

from capchain.macaroon import (
    CapabilityMacaroon,
    IntegrityLevel,
    VerificationContext,
    issue_third_party_discharge,
    verify_capability,
)


class TestCapabilityMacaroon(unittest.TestCase):
    def setUp(self) -> None:
        self.root_key = b"test-root-secret-key-32-bytes!!!"
        self.tp_key = b"test-hitl-third-party-key-32b!!!"
        self.now = 1_800_000_000.0

    def test_offline_attenuation_wire_roundtrip_and_monotonic_narrowing(self) -> None:
        root = CapabilityMacaroon.mint(root_key=self.root_key, issued_at=self.now)
        t1 = root.add_first_party_caveat("tenant", "acme")
        t1 = t1.add_first_party_caveat("allowed_tools", ["read_file", "create_pr", "deploy"])
        t1 = t1.add_first_party_caveat("max_spend_usd", 20.0)
        t1 = t1.add_first_party_caveat("expires_at", self.now + 300.0)

        # Subagent offline-attenuates WITHOUT root_key
        wire = t1.serialize()
        reloaded = CapabilityMacaroon.deserialize(wire)
        t2 = reloaded.add_first_party_caveat("allowed_tools", ["read_file", "deploy"])
        t2 = t2.add_first_party_caveat("max_spend_usd", 5.0)
        # Attempt to widen back to $50 and add back create_pr -> monotonic folding MUST ignore widening!
        t3 = t2.add_first_party_caveat("max_spend_usd", 50.0)
        t3 = t3.add_first_party_caveat("allowed_tools", ["read_file", "create_pr", "deploy"])

        # Allowed under narrowed scope ($4 <= $5, read_file in intersection)
        ok = verify_capability(
            t3,
            root_key=self.root_key,
            ctx=VerificationContext(
                tool_name="read_file",
                tenant_id="acme",
                requested_spend_usd=4.0,
                now_epoch=self.now + 10,
            ),
        )
        self.assertTrue(ok.valid)

        # Widened spend ($10 > $5) MUST FAIL despite later caveat saying 50.0
        bad_spend = verify_capability(
            t3,
            root_key=self.root_key,
            ctx=VerificationContext(
                tool_name="read_file",
                tenant_id="acme",
                requested_spend_usd=10.0,
                now_epoch=self.now + 10,
            ),
        )
        self.assertFalse(bad_spend.valid)
        self.assertTrue(any("spend_budget_exceeded" in r for r in bad_spend.reasons))

        # Removed tool (`create_pr`) MUST FAIL despite later caveat attempting to re-add it
        bad_tool = verify_capability(
            t3,
            root_key=self.root_key,
            ctx=VerificationContext(
                tool_name="create_pr",
                tenant_id="acme",
                requested_spend_usd=1.0,
                now_epoch=self.now + 10,
            ),
        )
        self.assertFalse(bad_tool.valid)
        self.assertTrue(any("tool_not_in_attenuated_scope" in r for r in bad_tool.reasons))

    def test_anti_taint_laundering_and_signature_forgery_rejection(self) -> None:
        tok = CapabilityMacaroon.mint(root_key=self.root_key, issued_at=self.now)
        tainted = tok.add_first_party_caveat("context_integrity", "UNTRUSTED")
        laundered = tainted.add_first_party_caveat("context_integrity", "TRUSTED")

        res = verify_capability(
            laundered,
            root_key=self.root_key,
            ctx=VerificationContext(
                tool_name="open_pull_request",
                required_min_integrity=IntegrityLevel.VERIFIED,
                now_epoch=self.now + 5,
            ),
        )
        self.assertFalse(res.valid)
        self.assertTrue(any("integrity_taint_blocked" in r for r in res.reasons))

        # Flipping 1 hex char in signature MUST fail cryptographic verification
        flipped_sig = ("0" if tok.signature_hex[0] != "0" else "1") + tok.signature_hex[1:]
        forged = CapabilityMacaroon(
            token_id=tok.token_id,
            root_key_id=tok.root_key_id,
            issued_at=tok.issued_at,
            nonce=tok.nonce,
            caveats=tok.caveats,
            signature_hex=flipped_sig,
        )
        forged_res = verify_capability(
            forged,
            root_key=self.root_key,
            ctx=VerificationContext(tool_name="read_file", now_epoch=self.now + 5),
        )
        self.assertFalse(forged_res.valid)
        self.assertIn("cryptographic_signature_invalid_or_tampered", forged_res.reasons)

    def test_third_party_discharge_binding_blocks_cross_token_replay(self) -> None:
        tok_a = CapabilityMacaroon.mint(root_key=self.root_key, issued_at=self.now).add_third_party_caveat(
            location="hitl-service",
            third_party_key=self.tp_key,
            predicate="approve_wire",
        )
        tok_b = CapabilityMacaroon.mint(root_key=self.root_key, issued_at=self.now).add_third_party_caveat(
            location="hitl-service",
            third_party_key=self.tp_key,
            predicate="approve_wire",
        )
        cid_a = tok_a.caveats[0].cid
        assert cid_a is not None
        raw_dis_a = issue_third_party_discharge(
            location="hitl-service", third_party_key=self.tp_key, cid=cid_a
        )

        # Missing discharge -> rejected
        ctx = VerificationContext(tool_name="wire", now_epoch=self.now + 5)
        self.assertFalse(verify_capability(tok_a, root_key=self.root_key, ctx=ctx).valid)

        # Properly bound discharge -> accepted on tok_a
        bound_a = tok_a.bind_discharge(raw_dis_a)
        self.assertTrue(verify_capability(tok_a, root_key=self.root_key, ctx=ctx, discharges=[bound_a]).valid)

        # Replaying bound_a on tok_b -> REJECTED!
        self.assertFalse(verify_capability(tok_b, root_key=self.root_key, ctx=ctx, discharges=[bound_a]).valid)


if __name__ == "__main__":
    unittest.main()
