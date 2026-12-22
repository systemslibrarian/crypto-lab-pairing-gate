"""The Pairing Gate game: publish a rogue key last and sign alone for two signers.

Every game makes a new honest key pair and a new message. The honest signer publishes PK_1
and signs nothing. You publish the second key, last, and return one signature and one proof
of possession. You win when the NAIVE aggregate verifier accepts your signature for the set
{PK_1, your key} and the proof-of-possession check refuses your key.

This file is a separate Python version of the game on the page. It uses only the Python
standard library and labkit/bls12381.py.
"""

import secrets
from collections import namedtuple

from labkit import bls12381 as curve

EXERCISES = ("rogue-key",)
KEY_BYTES = 96  # one point in G2
SIGNATURE_BYTES = 48  # one point in G1
PROOF_BYTES = 48  # one point in G1
SCALAR_BYTES = 32
HELPER_LIMIT = 64
ACCOUNT_BYTES = 8
MAX_MESSAGE_BYTES = 4096

# The tags of the BLS signature draft for "signatures in G1, with proof of possession".
SIGNATURE_DOMAIN = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_"
PROOF_DOMAIN = b"BLS_POP_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_"

Signer = namedtuple("Signer", "honest_key message")
Evaluation = namedtuple("Evaluation", "key_is_valid signature_is_point aggregate_key aggregate_is_infinity naive_accepts pop_refuses won")
Result = namedtuple("Result", "won title detail")

SHAPE = (
    f"forge(oracle) must return three bytes values: your public key ({KEY_BYTES} bytes), "
    f"the signature ({SIGNATURE_BYTES} bytes) and the proof ({PROOF_BYTES} bytes). "
    "End your function with: return rogue_key, signature, proof"
)


def new_honest_signer():
    """A new honest signer and a new message. The secret key ends with this function."""
    key = curve.multiply(secrets.randbelow(curve.R - 1) + 1, curve.G2)
    message = f"Transfer 1000 ETH to account {secrets.token_hex(ACCOUNT_BYTES)}"
    return Signer(curve.encode(key, KEY_BYTES), message.encode())


def point_or_none(data):
    """Decode a point, or None for bytes that are not a point. Infinity also gives None."""
    try:
        return curve.decode(data)
    except ValueError:
        return None


def is_point(data):
    try:
        curve.decode(data)
    except ValueError:
        return False
    return True


def evaluate(key_bytes, signature, proof, signer):
    """Each win condition on its own."""
    key = point_or_none(key_bytes)
    aggregate, naive_accepts, pop_refuses = None, False, True
    if key is not None:
        # The naive verifier: add the two keys, then check one signature. It asks for no proof.
        aggregate = curve.add(curve.decode(signer.honest_key), key)
        naive_accepts = curve.verify(aggregate, curve.hash_to_g1(signer.message, SIGNATURE_DOMAIN), point_or_none(signature))
        # The defence: a key enters the set only with a valid proof of possession.
        pop_refuses = not curve.verify(key, curve.hash_to_g1(key_bytes, PROOF_DOMAIN), point_or_none(proof))
    return Evaluation(key is not None, is_point(signature),
                      None if key is None else curve.encode(aggregate, KEY_BYTES),
                      key is not None and aggregate is None,
                      naive_accepts, pop_refuses, naive_accepts and pop_refuses)


def explain(result):
    """Name the first condition that failed, with the same titles as the page."""
    if result.won:
        return Result(True, "Rogue key accepted: you signed alone for both signers",
                      "the naive verifier accepted your signature, and the proof-of-possession check refused your key")
    if not result.key_is_valid:
        return Result(False, "Your public key is not a valid key",
                      "a public key is the 96 bytes of a point in G2, and not the point at infinity")
    proof = f"your key {'did not pass' if result.pop_refuses else 'passed'} the proof-of-possession check"
    if result.aggregate_is_infinity:
        return Result(False, "The aggregate key is the point at infinity",
                      f"PK_1 and your key cancelled completely, and the verifier refuses that; {proof}")
    if not result.naive_accepts:
        reason = ("the signature must be valid for the aggregate key PK_1 + PK_2, where PK_2 is your key"
                  if result.signature_is_point else "the 48 signature bytes are not a point in G1")
        return Result(False, "The naive verifier refused this signature", f"{reason}; {proof}")
    return Result(False, "The proof-of-possession check accepted your key",
                  "a rogue key is one that this check must refuse")


def read_answer(answer):
    """Check the answer in the same order as the page. Every refusal ends the game as an error."""
    if not isinstance(answer, (tuple, list)) or len(answer) != 3:
        raise TypeError(SHAPE)
    sizes = (("your public key", KEY_BYTES), ("the signature", SIGNATURE_BYTES), ("the proof", PROOF_BYTES))
    for number, ((name, size), value) in enumerate(zip(sizes, answer), start=1):
        if not isinstance(value, bytes):
            raise TypeError(f"Value {number}, {name}, must be bytes. {SHAPE}")
        if len(value) != size:
            raise ValueError(f"Wrong length: {name} must be exactly {size} bytes, but it has {len(value)} bytes.")
    return tuple(answer)


def read_arguments(arguments, count, usage):
    """The arguments of one helper call. As on the page, one list counts as several arguments."""
    if len(arguments) == 1:
        arguments = arguments[0]
    if not isinstance(arguments, (tuple, list)) or len(arguments) != count:
        raise TypeError(f"Call it like this: {usage}")
    return arguments


def read_one(arguments):
    """The argument of a helper that takes one value: None when there is none, a list for several."""
    return arguments[0] if len(arguments) == 1 else list(arguments) or None


def read_point(value, usage):
    if not isinstance(value, bytes):
        raise TypeError(f"A point must be bytes. Call it like this: {usage}")
    if len(value) not in (SIGNATURE_BYTES, KEY_BYTES):
        raise ValueError(f"A point has {SIGNATURE_BYTES} bytes (G1) or {KEY_BYTES} bytes (G2), but you sent {len(value)} bytes.")
    try:
        return curve.decode(value)
    except ValueError:
        raise ValueError(f"These {len(value)} bytes are not a point in {'G1' if len(value) == SIGNATURE_BYTES else 'G2'}.") from None


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise="rogue-key", signer=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._signer = signer or new_honest_signer()
        self._calls = 0

    def _count(self):
        """The same order as the page: count the call first, then read its arguments."""
        self._calls += 1
        if self._calls > HELPER_LIMIT:
            raise RuntimeError(f"This game allows at most {HELPER_LIMIT} calls to its public helper oracles.")

    def info(self, *arguments):
        """The public values: the generator of G2, the honest signer's public key and the message."""
        self._count()
        # The page receives info(), info(None), info([]) and info(()) alike: no argument.
        if arguments not in ((), (None,), ([],), ((),)):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {"generator": curve.encode(curve.G2, KEY_BYTES), "honest_key": self._signer.honest_key, "message": self._signer.message}

    def add(self, *arguments):
        """add(p, q): the point p + q. Both points must be in the same group."""
        self._count()
        usage = "oracle.add(p, q)"
        first, second = read_arguments(arguments, 2, usage)
        p, q = read_point(first, usage), read_point(second, usage)
        if len(first) != len(second):
            raise ValueError("oracle.add needs two points of the same group, but you sent one point of G1 (48 bytes) and one of G2 (96 bytes).")
        return curve.encode(curve.add(p, q), len(first))

    def negate(self, *arguments):
        """negate(p): the point -p."""
        self._count()
        value = read_one(arguments)
        return curve.encode(curve.negate(read_point(value, "oracle.negate(p)")), len(value))

    def multiply(self, *arguments):
        """multiply(scalar, p): the point scalar * p. The scalar is 32 bytes, big-endian."""
        self._count()
        usage = "oracle.multiply(scalar, p)"
        scalar, value = read_arguments(arguments, 2, usage)
        if not isinstance(scalar, bytes) or len(scalar) != SCALAR_BYTES:
            raise TypeError(f"The scalar must be {SCALAR_BYTES} bytes, big-endian. Call it like this: {usage}")
        number = int.from_bytes(scalar, "big")
        if not 1 <= number < curve.R:
            raise ValueError("The scalar must be from 1 to r - 1, where r is the group order.")
        return curve.encode(curve.multiply(number, read_point(value, usage)), len(value))

    def hash_message(self, *arguments):
        """hash_message(message): the point H(message) in G1 that a signature signs."""
        self._count()
        message = read_one(arguments)
        if not isinstance(message, bytes) or len(message) > MAX_MESSAGE_BYTES:
            raise TypeError(f"The message must be bytes, at most {MAX_MESSAGE_BYTES} of them. Call it like this: oracle.hash_message(message)")
        return curve.encode(curve.hash_to_g1(message, SIGNATURE_DOMAIN), SIGNATURE_BYTES)

    def hash_proof(self, *arguments):
        """hash_proof(public_key): the point in G1 that a proof of possession signs."""
        self._count()
        key = read_one(arguments)
        if not isinstance(key, bytes) or len(key) != KEY_BYTES:
            raise TypeError(f"The public key must be {KEY_BYTES} bytes. Call it like this: oracle.hash_proof(public_key)")
        return curve.encode(curve.hash_to_g1(key, PROOF_DOMAIN), PROOF_BYTES)

    def finish(self, answer):
        return explain(evaluate(*read_answer(answer), self._signer))


def create_game(exercise):
    return Game(exercise)
