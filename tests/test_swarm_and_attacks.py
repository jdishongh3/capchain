import unittest

from capchain.attacks import run_8_attack_chaos_suite
from capchain.merkle import verify_inclusion_proof


class TestMultiAgentSwarmAndChaosSuite(unittest.TestCase):
    def test_all_8_adversarial_multi_agent_attacks_are_defeated(self) -> None:
        rep = run_8_attack_chaos_suite()
        self.assertTrue(rep.all_passed)
        self.assertEqual(rep.legitimate_calls_succeeded, 3)
        self.assertEqual(rep.attacks_total, 8)
        self.assertEqual(rep.attacks_defeated, 8)
        self.assertTrue(rep.selective_proof_verified)
        self.assertTrue(verify_inclusion_proof(rep.sample_proof))

        for atk in rep.attacks:
            with self.subTest(attack=atk.attack_id):
                self.assertTrue(atk.defeated, f"Attack {atk.attack_id} was not defeated!")
                self.assertTrue(atk.reasons)


if __name__ == "__main__":
    unittest.main()
