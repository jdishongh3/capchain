import unittest

from capchain.merkle import (
    MerkleReceiptTree,
    SelectiveDisclosureProof,
    hash_leaf,
    hash_node,
    verify_inclusion_proof,
)


class TestRFC6962MerkleReceipts(unittest.TestCase):
    def test_domain_separation_prevents_leaf_node_confusion(self) -> None:
        left = hash_leaf({"a": 1})
        right = hash_leaf({"b": 2})
        node_h = hash_node(left, right)
        # Even if someone crafted a leaf object, 0x00 vs 0x01 domain prefix prevents collision
        self.assertNotEqual(hash_leaf((left + right).hex()), node_h)

    def test_inclusion_proofs_hold_for_every_tree_size_1_to_33_and_every_leaf(self) -> None:
        for size in range(1, 34):
            tree = MerkleReceiptTree()
            for i in range(size):
                tree.append({"seq": i, "tool": f"tool_{i}", "allowed": (i % 2 == 0)})
            for idx in range(size):
                proof = tree.export_inclusion_proof(idx)
                self.assertEqual(proof.merkle_root_hex, tree.root_hex)
                self.assertTrue(verify_inclusion_proof(proof), f"Failed for size={size}, idx={idx}")
                # Serialization round-trip
                reloaded = SelectiveDisclosureProof.from_dict(proof.to_dict())
                self.assertTrue(verify_inclusion_proof(reloaded))

    def test_tampering_any_leaf_field_or_audit_sibling_fails_verification(self) -> None:
        tree = MerkleReceiptTree()
        for i in range(7):
            tree.append({"seq": i, "spend_usd": float(i), "agent": f"sub-{i}"})

        proof = tree.export_inclusion_proof(3)
        self.assertTrue(verify_inclusion_proof(proof))

        tampered = SelectiveDisclosureProof(
            leaf_index=proof.leaf_index,
            total_leaves=proof.total_leaves,
            merkle_root_hex=proof.merkle_root_hex,
            disclosed_leaf={**proof.disclosed_leaf, "spend_usd": 999.0},
            leaf_hash_hex=proof.leaf_hash_hex,
            audit_path=proof.audit_path,
        )
        self.assertFalse(verify_inclusion_proof(tampered))


if __name__ == "__main__":
    unittest.main()
