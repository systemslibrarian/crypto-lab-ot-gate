import json
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from labkit.game import GameError, OTGame, fixture_view  # noqa: E402
from solutions.honest_baseline import adversary as honest_baseline  # noqa: E402
from solutions.torsion_test import adversary as torsion_test  # noqa: E402


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
        for case in cases:
            self.assertEqual(fixture_view(case), case["view"], case["name"])

    def test_contract_budget_and_sticky_failure(self):
        malformed = OTGame("honest", bit=0, sender_scalar=7, receiver_scalar=11)
        with self.assertRaisesRegex(GameError, r"message\(None\)"):
            malformed.message(0)
        with self.assertRaisesRegex(GameError, r"message\(None\)"):
            malformed.message(None)
        repeated = OTGame("honest", bit=0, sender_scalar=7, receiver_scalar=11)
        repeated.message(None)
        with self.assertRaisesRegex(GameError, "one message"):
            repeated.message(None)
        for answer in (True, False, -1, 2, "0", None):
            invalid = OTGame("honest", bit=0, sender_scalar=7, receiver_scalar=11)
            with self.assertRaisesRegex(GameError, "integer 0 or 1"):
                invalid.finish(answer)

    def test_malicious_sender_solution_is_exact(self):
        for bit in (0, 1):
            for receiver_scalar in range(20):
                game = OTGame("malicious-sender", bit=bit, sender_scalar=7, receiver_scalar=receiver_scalar)
                self.assertTrue(game.finish(torsion_test(game)))

    def test_honest_baseline_tracks_one_half(self):
        source = random.Random("ot-gate/honest-baseline")
        trials = 1000
        wins = 0
        for _ in range(trials):
            bit = source.randrange(2)
            game = OTGame("honest", bit=bit, sender_scalar=7, receiver_scalar=source.randrange(1_000_000))
            wins += int(game.finish(honest_baseline(game)))
        self.assertLess(abs(wins / trials - 0.5), 0.05)


if __name__ == "__main__":
    unittest.main()
