"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import bls12381 as curve  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "rogue-key.json").read_text(encoding="utf-8"))
ROGUE, CONTROL, OWN, BAD, HELPERS = (FIXTURE[name] for name in ("rogue", "control", "own_key", "bad_points", "helpers"))


def h(text):
    return bytes.fromhex(text)


def answer(row, **changes):
    row = {**row, **changes}
    return h(row["key"]), h(row["signature"]), h(row["proof"])


def fixture_signer():
    return oracle.Signer(h(FIXTURE["honest_key"]), FIXTURE["message"].encode())


def fixture_game():
    return oracle.Game("rogue-key", fixture_signer())


@lru_cache(maxsize=None)
def evaluate_once(*values):
    return oracle.evaluate(*values, fixture_signer())


def evaluate(row, **changes):
    return evaluate_once(*answer(row, **changes))  # a pairing is slow, so no answer is judged twice


class CurveTests(unittest.TestCase):
    def test_published_hash_to_curve_rows(self):
        domain = FIXTURE["hash_to_g1_rows"]["domain"].encode()
        for row in FIXTURE["hash_to_g1_rows"]["rows"]:
            x, y = curve.hash_to_g1(row["message"].encode(), domain)
            self.assertEqual((format(x, "096x"), format(y, "096x")), (row["x"], row["y"]))

    def test_published_drand_signatures(self):
        for row in FIXTURE["drand_rows"]:
            hashed = curve.hash_to_g1(hashlib.sha256(row["round"].to_bytes(8, "big")).digest(), row["domain"].encode())
            key, signature = curve.decode(h(row["public_key"])), curve.decode(h(row["signature"]))
            self.assertTrue(curve.verify(key, hashed, signature), row["round"])

    def test_points_have_one_byte_form_and_others_are_refused(self):
        for name in ("key_outside_subgroup", "key_not_on_curve", "signature_outside_subgroup", "signature_not_on_curve"):
            with self.assertRaises(ValueError, msg=name):
                curve.decode(h(BAD[name]))
        good = h(OWN["key"])
        for first in (good[0] & 0x7F, good[0] | 0x40):  # not marked as compressed; marked as infinity
            with self.assertRaisesRegex(ValueError, "flag bits"):
                curve.decode(bytes([first]) + good[1:])
        for data in (b"\xe0" + bytes(47), b"\xc0" + bytes(46) + b"\x01", b"\x40" + bytes(47)):
            with self.assertRaisesRegex(ValueError, "flag bits"):
                curve.decode(data)
        with self.assertRaisesRegex(ValueError, "not smaller than P"):
            curve.decode((curve.P | 1 << 383).to_bytes(48, "big"))
        self.assertIsNone(curve.decode(h(BAD["key_infinity"])))
        self.assertIsNone(curve.decode(h(BAD["signature_infinity"])))


class GameTests(unittest.TestCase):
    def test_the_helpers_agree_with_the_fixture(self):
        game = fixture_game()
        honest, generator, t = h(FIXTURE["honest_key"]), h(FIXTURE["generator"]), h(FIXTURE["t"])
        point = h(HELPERS["message_point"])
        for found, expected in (
            (game.hash_message(FIXTURE["message"].encode()), HELPERS["message_point"]),
            (game.hash_message(b""), HELPERS["empty_message_point"]),
            (game.hash_proof(honest), HELPERS["honest_key_hashed_for_proof"]),
            (game.negate(point), HELPERS["message_point_negated"]),
            (game.negate(honest), HELPERS["honest_key_negated"]),
            (game.add(point, point), HELPERS["message_point_doubled"]),
            (game.add([honest, generator]), HELPERS["honest_key_plus_generator"]),
            (game.add(honest, h(HELPERS["honest_key_negated"])), BAD["key_infinity"]),
            (game.multiply(t, point), HELPERS["t_times_message_point"]),
            (game.multiply(t, generator), HELPERS["t_times_generator"]),
            (game.multiply(h(FIXTURE["honest_secret"]), generator), FIXTURE["honest_key"]),
            (game.multiply((curve.R - 1).to_bytes(32, "big"), honest), HELPERS["honest_key_negated"]),
        ):
            self.assertEqual(found.hex(), expected)

    def test_each_win_condition_matters_on_its_own(self):
        rows = [ROGUE, CONTROL, OWN, FIXTURE["honest_pair"], FIXTURE["rogue_with_valid_proof"],
                FIXTURE["rogue_signed_under_proof_domain"], FIXTURE["cancelling_key"]]
        for row in rows:
            result = evaluate(row)
            self.assertEqual((result.naive_accepts, not result.pop_refuses), (row["naive_accepts"], row["proof_accepted"]), row["comment"])
            self.assertEqual(result.aggregate_key.hex(), row["aggregate_key"], row["comment"])
            self.assertEqual(result.won, row is ROGUE, row["comment"])
        for key in (BAD["key_outside_subgroup"], BAD["key_not_on_curve"], BAD["key_infinity"]):
            result = evaluate(ROGUE, key=key)
            self.assertEqual((result.key_is_valid, result.naive_accepts, result.pop_refuses, result.won), (False, False, True, False))
        self.assertFalse(evaluate(ROGUE, signature=BAD["signature_infinity"]).naive_accepts)
        other = fixture_signer()._replace(message=b"another message")
        self.assertFalse(oracle.evaluate(*answer(ROGUE), other).naive_accepts)

    def test_titles_and_details_name_the_first_failure_as_the_page_does(self):
        def judged(row, **changes):
            result = oracle.explain(evaluate(row, **changes))
            return result.title, result.detail

        self.assertEqual(judged(ROGUE)[0], "Rogue key accepted: you signed alone for both signers")
        self.assertEqual(judged(ROGUE, key=BAD["key_infinity"])[0], "Your public key is not a valid key")
        title, detail = judged(FIXTURE["cancelling_key"])
        self.assertEqual(title, "The aggregate key is the point at infinity")
        self.assertIn("did not pass", detail)
        self.assertIn("passed", judged(FIXTURE["cancelling_key"], proof=FIXTURE["cancelling_key"]["valid_proof"])[1])
        title, detail = judged(CONTROL)
        self.assertEqual(title, "The naive verifier refused this signature")
        self.assertIn("PK_1 + PK_2", detail)
        self.assertIn("did not pass", detail)
        self.assertIn("your key passed", judged(OWN)[1])
        self.assertIn("not a point in G1", judged(ROGUE, signature=BAD["signature_not_on_curve"])[1])
        self.assertEqual(judged(FIXTURE["rogue_with_valid_proof"])[0], "The proof-of-possession check accepted your key")

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        facts = fixture_game().info()
        self.assertEqual(set(facts), {"generator", "honest_key", "message"})
        self.assertEqual((facts["generator"].hex(), facts["honest_key"].hex()), (FIXTURE["generator"], FIXTURE["honest_key"]))
        first, second = oracle.create_game("rogue-key").info(), oracle.create_game("rogue-key").info()
        self.assertRegex(first["message"].decode(), r"^Transfer 1000 ETH to account [0-9a-f]{16}$")
        self.assertNotEqual(first["honest_key"], second["honest_key"])
        self.assertNotEqual(first["message"], second["message"])

    def test_wrong_answers_stop_the_game(self):
        key, signature, proof = answer(ROGUE)
        self.assertTrue(fixture_game().finish([key, signature, proof]).won)
        for wrong in (None, 7, "text", key, (), (key, signature), (key, signature, proof, proof), {"message": key, "tag": signature}):
            with self.assertRaisesRegex(TypeError, "must return three bytes values"):
                fixture_game().finish(wrong)
        for wrong in ((ROGUE["key"], signature, proof), (key, None, proof), (key, signature, 1)):
            with self.assertRaisesRegex(TypeError, "must be bytes"):
                fixture_game().finish(wrong)
        for wrong in ((signature, signature, proof), (key, key, proof), (key, signature, proof[1:])):
            with self.assertRaisesRegex(ValueError, "Wrong length"):
                fixture_game().finish(wrong)

    def test_wrong_calls_stop_the_game(self):
        key, point, _ = answer(ROGUE)
        one = (1).to_bytes(32, "big")
        facts = fixture_game().info()
        for empty in (None, [], ()):  # as on the page, these all mean "no argument"
            self.assertEqual(fixture_game().info(empty), facts)
        for name, arguments, message in (
            ("info", ("key",), "nothing between the parentheses"),
            ("info", ([None],), "nothing between the parentheses"),
            ("add", (), r"oracle\.add\(p, q\)"),
            ("add", (key,), r"oracle\.add\(p, q\)"),
            ("add", (key, key, key), r"oracle\.add\(p, q\)"),
            ("add", (key, "q"), "A point must be bytes"),
            ("add", (key, point), "two points of the same group"),
            ("add", (key[1:], key), "but you sent 95 bytes"),
            ("negate", (), "A point must be bytes"),
            ("negate", (key, key), "A point must be bytes"),
            ("negate", (b"",), "but you sent 0 bytes"),
            ("negate", (h(BAD["key_outside_subgroup"]),), "not a point in G2"),
            ("negate", (h(BAD["signature_not_on_curve"]),), "not a point in G1"),
            ("multiply", (key,), r"oracle\.multiply\(scalar, p\)"),
            ("multiply", (5, key), "The scalar must be 32 bytes"),
            ("multiply", (one[1:], key), "The scalar must be 32 bytes"),
            ("multiply", (bytes(32), key), "from 1 to r - 1"),
            ("multiply", (curve.R.to_bytes(32, "big"), key), "from 1 to r - 1"),
            ("multiply", (one, None), "A point must be bytes"),
            ("hash_message", ("text",), "at most 4096"),
            ("hash_message", (bytes(oracle.MAX_MESSAGE_BYTES + 1),), "at most 4096"),
            ("hash_proof", (point,), "must be 96 bytes"),
        ):
            with self.assertRaisesRegex((TypeError, ValueError), message, msg=f"{name}{arguments!r:.40}"):
                getattr(fixture_game(), name)(*arguments)
        self.assertEqual(len(fixture_game().hash_message(bytes(oracle.MAX_MESSAGE_BYTES))), 48)

    def test_all_helper_calls_share_one_limit(self):
        point = h(HELPERS["message_point"])
        calls = {"info": (), "add": (point, point), "negate": (point,), "multiply": (bytes(31) + b"\x02", point),
                 "hash_message": (b"",), "hash_proof": (h(FIXTURE["generator"]),)}
        for name, arguments in calls.items():
            # Every method uses up one of the 64 calls, and every method is refused after them.
            game = fixture_game()
            getattr(game, name)(*arguments)
            for _ in range(oracle.HELPER_LIMIT - 1):
                game.info()
            with self.assertRaisesRegex(RuntimeError, "at most 64 calls", msg=name):
                getattr(game, name)(*arguments)
            with self.assertRaisesRegex(RuntimeError, "at most 64 calls", msg=name):
                game.info()


class ProgramTests(unittest.TestCase):
    def test_solution_wins_fresh_games_and_the_control_and_starter_do_not(self):
        solution = (ROOT / "solutions" / "rogue_key.py").read_text(encoding="utf-8")
        removed = 'oracle.negate(info["honest_key"])'
        self.assertIn(removed, solution)
        with tempfile.TemporaryDirectory() as folder:
            # The control is the solution without its key idea: it adds PK_1 where the attack subtracts it.
            control = Path(folder) / "control.py"
            control.write_text(solution.replace(removed, 'info["honest_key"]'), encoding="utf-8")
            for path, wins in ((ROOT / "solutions" / "rogue_key.py", True), (control, False)):
                start = run_game.load_program(path)
                self.assertEqual(run_game.play(start(), "rogue-key").won, wins, path.name)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, line in (("solutions", "rogue-key: 1/1 wins"), ("starters", "rogue-key: 0/1 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "rogue_key.py"), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
