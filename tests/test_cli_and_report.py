import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from capchain.cli import main, run_benchmark


class TestCLIAndReport(unittest.TestCase):
    def test_cli_mint_attenuate_inspect_verify_and_demo_report(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["mint", "--tenant", "acme", "--tools", "read_file,open_pr", "--max-spend", "15"])
        self.assertEqual(rc, 0)
        root_tok = json.loads(buf.getvalue())["token"]

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = main(["attenuate", root_tok, "--agent", "worker-1", "--tools", "read_file", "--max-spend", "4"])
        self.assertEqual(rc2, 0)
        child_tok = json.loads(buf2.getvalue())["token"]

        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            rc3 = main(["inspect", child_tok])
        self.assertEqual(rc3, 0)
        insp = json.loads(buf3.getvalue())
        self.assertEqual(insp["effective"]["allowed_tools"], ["read_file"])
        self.assertEqual(insp["effective"]["max_spend_usd"], 4.0)

        # Valid call succeeds
        buf4 = io.StringIO()
        with redirect_stdout(buf4):
            rc4 = main(["verify", child_tok, "--tool", "read_file", "--tenant", "acme", "--spend", "2"])
        self.assertEqual(rc4, 0)

        # Over-budget call fails with exit code 2
        buf5 = io.StringIO()
        with redirect_stdout(buf5):
            rc5 = main(["verify", child_tok, "--tool", "read_file", "--tenant", "acme", "--spend", "9"])
        self.assertEqual(rc5, 2)

        with tempfile.TemporaryDirectory() as tmpd:
            proof_path = Path(tmpd) / "proof.json"
            html_path = Path(tmpd) / "report.html"
            buf6 = io.StringIO()
            with redirect_stdout(buf6):
                rc6 = main(["demo", "--proof-out", str(proof_path), "--report", str(html_path)])
            self.assertEqual(rc6, 0)
            self.assertTrue(proof_path.exists())
            self.assertIn("ALL 8/8 ADVERSARIAL ATTACKS DEFEATED", html_path.read_text(encoding="utf-8"))

            buf7 = io.StringIO()
            with redirect_stdout(buf7):
                rc7 = main(["verify-proof", str(proof_path)])
            self.assertEqual(rc7, 0)
            self.assertTrue(json.loads(buf7.getvalue())["valid"])

    def test_benchmark_runs_cleanly(self) -> None:
        b = run_benchmark(iterations=50)
        self.assertEqual(b["iterations"], 50)
        self.assertGreater(b["verify_throughput_ops_per_sec"], 1000.0)


if __name__ == "__main__":
    unittest.main()
