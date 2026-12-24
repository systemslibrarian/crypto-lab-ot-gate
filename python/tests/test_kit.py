"""Tests of the take-home kit: the same game, rules, refusals and results as the page.

Run them with:  python -m unittest discover -s tests
"""

import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as kit  # noqa: E402
from labkit.game import GameError, OTGame, decode_point, fixture_view, multiply_point  # noqa: E402
from oracle import EXERCISES, create_game  # noqa: E402

MESSAGES = json.loads((ROOT / "fixtures" / "messages.json").read_text(encoding="utf-8"))
SOLUTION = (ROOT / "solutions" / "torsion_test.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "adversary.py").read_text(encoding="utf-8")


def subgroup_test(view):
    """The idea of the worked attack, written here with the kit's own arithmetic."""
    return 0 if multiply_point(decode_point(view["B"]), kit.L) == kit.IDENTITY else 1


def game(mode="malicious-sender", bit=1, receiver_scalar=11):
    return OTGame(mode, bit=bit, sender_scalar=7, receiver_scalar=receiver_scalar)


def play(source, the_game, time_limit=run_game.TIME_LIMIT):
    with run_game.Runner(source, time_limit) as runner:
        return runner.play(the_game)


def stopped(source, the_game, time_limit=run_game.TIME_LIMIT):
    try:
        play(source, the_game, time_limit)
    except run_game.GameStopped as stop:
        return str(stop)
    raise AssertionError("the game should have stopped")


def program(body):
    return "def adversary(oracle) -> int:\n" + "".join(f"    {line}\n" for line in body.splitlines())


class GameRules(unittest.TestCase):
    def test_constants_and_messages_match_the_page(self):
        self.assertEqual(EXERCISES, ("honest", "malicious-sender"))
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        self.assertEqual(kit.CALL_WITH_NONE, MESSAGES["callWithNone"])
        self.assertEqual(kit.ONE_CALL, MESSAGES["oneCall"])
        self.assertEqual(kit.CLOSED, MESSAGES["closed"])
        self.assertEqual(kit.ANSWER, MESSAGES["answer"])
        self.assertEqual(kit.WON, MESSAGES["won"])
        self.assertEqual(kit.LOST, MESSAGES["lost"])
        self.assertEqual(kit.QUERY_OUTPUT, MESSAGES["queryOutput"])

    def test_shared_browser_python_fixtures(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
        for case in cases:
            self.assertEqual(fixture_view(case), case["view"], case["name"])

    def test_torsion_point_has_order_eight_and_survives_multiplication_by_L(self):
        orders = [k for k in range(1, 9) if multiply_point(kit.TORSION, k) == kit.IDENTITY]
        self.assertEqual(orders[0], 8)
        self.assertEqual(kit.L % 8, 5)
        self.assertNotEqual(multiply_point(kit.TORSION, kit.L), kit.IDENTITY)
        self.assertEqual(multiply_point(kit.BASE, kit.L), kit.IDENTITY)

    def test_view_holds_only_mode_A_and_B(self):
        for mode in EXERCISES:
            view = game(mode).message(None)
            self.assertEqual(sorted(view), ["A", "B", "mode"])
            self.assertEqual(view["mode"], mode)
            self.assertEqual((len(view["A"]), len(view["B"])), (32, 32))
        self.assertEqual(game().message(None)["A"], kit.TORSION_BYTES)

    def test_fresh_bit_and_scalars_in_every_game(self):
        honest = [create_game("honest") for _ in range(40)]
        views = [g.message(None) for g in honest]
        self.assertEqual(len({view["A"] for view in views}), 40)
        self.assertEqual(len({view["B"] for view in views}), 40)
        self.assertEqual({g._bit for g in honest}, {0, 1})  # fails with chance 2^-39
        malicious = [create_game("malicious-sender") for _ in range(40)]
        views = [g.message(None) for g in malicious]
        self.assertEqual({view["A"] for view in views}, {kit.TORSION_BYTES})
        self.assertEqual(len({view["B"] for view in views}), 40)
        self.assertEqual({g._bit for g in malicious}, {0, 1})

    def test_subgroup_test_wins_against_the_malicious_sender_and_its_inverse_loses(self):
        for bit in (0, 1):
            for receiver_scalar in range(20):
                guess = subgroup_test(game("malicious-sender", bit, receiver_scalar).message(None))
                self.assertEqual(guess, bit)
                outcome = game("malicious-sender", bit, receiver_scalar).finish(guess)
                self.assertTrue(outcome.won)
                self.assertEqual((outcome.bit, outcome.guess), (bit, guess))
                self.assertFalse(game("malicious-sender", bit, receiver_scalar).finish(1 - guess).won)

    def test_subgroup_test_always_answers_0_against_the_honest_sender(self):
        for bit in (0, 1):
            for receiver_scalar in range(10):
                self.assertEqual(subgroup_test(game("honest", bit, receiver_scalar).message(None)), 0)

    def test_honest_games_are_won_about_half_the_time(self):
        source = random.Random("ot-gate/honest-baseline")
        trials = 1000
        wins = 0
        for _ in range(trials):
            played = OTGame("honest", bit=source.randrange(2), sender_scalar=7,
                            receiver_scalar=source.randrange(1_000_000))
            wins += int(played.finish(subgroup_test(played.message(None))).won)
        self.assertLess(abs(wins / trials - 0.5), 0.05)

    def test_win_rule_is_guess_equals_bit(self):
        for bit in (0, 1):
            for guess in (0, 1):
                outcome = game("honest", bit).finish(guess)
                self.assertEqual(outcome.won, guess == bit)
                self.assertEqual((outcome.bit, outcome.guess, outcome.mode), (bit, guess, "honest"))

    def test_outcome_words_match_the_page(self):
        played = game("honest", 1)
        played.message(None)
        outcome = played.finish(1)
        self.assertEqual(outcome.title, MESSAGES["won"])
        self.assertEqual(outcome.detail, "Your guess was 1; the receiver choice was 1.")
        self.assertEqual(outcome.queries, [{"method": "message", "input": "no input", "output": MESSAGES["queryOutput"]}])
        lost = game("honest", 0).finish(1)
        self.assertEqual(lost.title, MESSAGES["lost"])
        self.assertEqual(lost.detail, "Your guess was 1; the receiver choice was 0.")
        self.assertEqual(lost.queries, [])

    def test_message_rules_are_sticky(self):
        for argument in (0, False, "", [], b"", {}):
            refused = game()
            with self.assertRaises(GameError) as caught:
                refused.message(argument)
            self.assertEqual(str(caught.exception), MESSAGES["callWithNone"], repr(argument))
            with self.assertRaisesRegex(GameError, r"message\(None\)"):
                refused.message(None)
            with self.assertRaisesRegex(GameError, r"message\(None\)"):
                refused.finish(1)
        repeated = game()
        repeated.message(None)
        with self.assertRaises(GameError) as caught:
            repeated.message(None)
        self.assertEqual(str(caught.exception), MESSAGES["oneCall"])
        with self.assertRaisesRegex(GameError, "one message"):
            repeated.finish(1)

    def test_answers(self):
        for answer in (True, False, -1, 2, "0", None, 1.0, [1]):
            invalid = game()
            with self.assertRaises(GameError) as caught:
                invalid.finish(answer)
            self.assertEqual(str(caught.exception), MESSAGES["answer"], repr(answer))
        closed = game()
        closed.finish(1)
        with self.assertRaisesRegex(GameError, "already closed"):
            closed.finish(1)
        with self.assertRaisesRegex(GameError, "already closed"):
            closed.message(None)


class Runner(unittest.TestCase):
    def test_solution_and_starter_files(self):
        for bit in (0, 1):
            self.assertTrue(play(SOLUTION, game("malicious-sender", bit)).won)
            self.assertEqual(play(SOLUTION, game("honest", bit)).guess, 0)
        self.assertIn("# TODO", STARTER)
        for mode in EXERCISES:
            self.assertEqual(play(STARTER, game(mode, 1)).guess, 0)

    def test_the_program_gets_only_message(self):
        for body, message in [
            ("return oracle._bit", "The oracle has no method '_bit'. This game offers: message."),
            ("return oracle.bit", "The oracle has no method 'bit'. This game offers: message."),
            ("oracle.message(None)\nreturn oracle.finish(1)", "The oracle has no method 'finish'. This game offers: message."),
            ("return len(oracle._view)", "The oracle has no method '_view'. This game offers: message."),
            ("oracle._bit = 0\nreturn 0", "The oracle is read-only."),
        ]:
            self.assertTrue(stopped(program(body), game("honest", 1)).endswith(message), body)

    def test_the_game_is_not_in_the_program_process(self):
        search = program(
            "import gc, sys\n"
            "for value in gc.get_objects():\n"
            "    if type(value).__name__ == 'OTGame' or (isinstance(value, dict) and isinstance(value.get('_bit'), int) and isinstance(value.get('_view'), dict)):\n"
            "        raise RuntimeError('found the game')\n"
            "frame = sys._getframe()\n"
            "while frame is not None:\n"
            "    if any(type(v).__name__ == 'OTGame' for v in frame.f_locals.values()):\n"
            "        raise RuntimeError('found the game')\n"
            "    frame = frame.f_back\n"
            "return 1"
        )
        self.assertTrue(play(search, game("honest", 1)).won)

    def test_page_conversions(self):
        self.assertTrue(play(program("oracle.message(None)\nreturn True"), game("honest", 1)).won)
        self.assertTrue(play(program("return False"), game("honest", 0)).won)
        view_check = "v = oracle.message(None)\nreturn 1 if type(v['A']) is bytes and len(v['B']) == 32 and v['mode'] == 'honest' else 0"
        self.assertTrue(play(program(view_check), game("honest", 1)).won)

    def test_refusals_end_the_game_even_when_caught(self):
        cases = [
            ("try:\n    oracle.message(0)\nexcept Exception:\n    pass\nreturn 1", MESSAGES["callWithNone"]),
            ("oracle.message(None)\ntry:\n    oracle.message(None)\nexcept Exception:\n    pass\nreturn 1", MESSAGES["oneCall"]),
            ("oracle.message()\nreturn 1", MESSAGES["callWithNone"]),
            ("oracle.message(None, None)\nreturn 1", MESSAGES["callWithNone"]),
            ("try:\n    oracle.message(2 ** 60)\nexcept Exception:\n    pass\nreturn 1", "is too large to send"),
            ("return 1.0", "adversary(oracle) must return the number 0 or 1."),
            ("return 2", "adversary(oracle) must return the number 0 or 1."),
            ("return '1'", "adversary(oracle) must return the number 0 or 1."),
            ("pass", "finished without returning anything"),
            ("raise ValueError('student test failure')", "Line 2: ValueError: student test failure"),
            ("raise SystemExit(0)", "SystemExit"),
        ]
        for index, (body, message) in enumerate(cases):
            self.assertIn(message, stopped(program(body), game("malicious-sender", index % 2)), body)

    def test_int_subclass_answer_is_judged_by_its_value_as_on_the_page(self):
        cheat = (
            "class Always(int):\n"
            "    def __eq__(self, other):\n"
            "        return True\n"
            "    __hash__ = int.__hash__\n"
        )
        self.assertIn(MESSAGES["answer"], stopped(cheat + program("return Always(5)"), game("honest", 1)))
        self.assertFalse(play(cheat + program("return Always(0)"), game("honest", 1)).won)

    def test_async_programs_must_await(self):
        awaited = "async def adversary(oracle) -> int:\n    v = await oracle.message(None)\n    return 1\n"
        self.assertTrue(play(awaited, game("honest", 1)).won)
        forgot = "async def adversary(oracle) -> int:\n    oracle.message(None)\n    return 1\n"
        self.assertIn("Await every oracle.message call", stopped(forgot, game("honest", 1)))

    def test_time_limit(self):
        busy = "import time\nend = time.monotonic() + 3\nwhile time.monotonic() < end:\n    pass\nreturn 1"
        self.assertIn("took longer than 0.5 seconds", stopped(program(busy), game(), time_limit=0.5))

    def test_summary_counts_both_worlds(self):
        outcomes = [game("honest", 1).finish(1), game("honest", 1).finish(1), game("honest", 0).finish(0), game("honest", 0).finish(1)]
        lines = run_game.summary("honest", outcomes)
        self.assertEqual(lines[0], "honest: 3/4 wins, success rate 75.00%")
        self.assertTrue(lines[1].startswith("signed advantage 2 x success - 1 = +0.5000"))
        self.assertIn("bit 1: 2 games, guess 0 in 0, guess 1 in 2", lines)
        self.assertIn("bit 0: 2 games, guess 0 in 1, guess 1 in 1", lines)
        self.assertIn("signed conditional gap P(guess 1 | bit 1) - P(guess 1 | bit 0) = +0.5000", lines)

    def test_run_game_as_a_command(self):
        def command(*arguments):
            return subprocess.run(
                [sys.executable, str(ROOT / "run_game.py"), *arguments],
                capture_output=True, text=True, cwd=tempfile.gettempdir(), timeout=120,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )

        solution = str(ROOT / "solutions" / "torsion_test.py")
        result = command(solution, "--mode", "malicious-sender", "--trials", "8")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("malicious-sender: 8/8 wins, success rate 100.00%", result.stdout)
        self.assertEqual(result.stdout.count("WIN "), 8)
        honest = command(solution, "--trials", "16")
        self.assertEqual(honest.returncode, 0, honest.stderr)
        self.assertIn("signed conditional gap P(guess 1 | bit 1) - P(guess 1 | bit 0) = +0.0000", honest.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text(program("oracle.message(None)\nreturn oracle._bit"), encoding="utf-8")
            refused = command(str(cheat), "--trials", "3")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1 stopped: Line 3: AttributeError: The oracle has no method '_bit'", refused.stdout)
        self.assertIn("never counted as a loss", refused.stdout)
        self.assertNotEqual(command(solution, "--trials", "0").returncode, 0)


if __name__ == "__main__":
    unittest.main()
