"""Sign alone for a set of two signers.

An honest signer has published PK_1. You publish the second key, and you publish it last.
The verifier adds the two keys and checks one signature. Return your public key, a signature
on the message and a proof of possession.
"""

import secrets

# The number of points in each group. A secret key is a number from 1 to R - 1.
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


def new_secret() -> bytes:
    """A random secret key: 32 bytes, big-endian."""
    return (secrets.randbelow(R - 1) + 1).to_bytes(32, "big")


def sign(oracle, secret, message):
    """An ordinary BLS signature: secret * H(message), 48 bytes."""
    return oracle.multiply(secret, oracle.hash_message(message))


def prove(oracle, secret, public_key):
    """A proof of possession: a signature on the public key itself, 48 bytes.
    It is valid only when `secret` is the secret key of `public_key`."""
    return oracle.multiply(secret, oracle.hash_proof(public_key))


# ---- your attack ----

def forge(oracle) -> tuple[bytes, bytes, bytes]:
    info = oracle.info()
    generator = info["generator"]  # the public key of a secret key k is k * generator, 96 bytes
    honest_key = info["honest_key"]  # PK_1, 96 bytes; the honest signer signs nothing
    message = info["message"]
    print("message:", message.decode())
    print("PK_1:", honest_key.hex())

    # The naive verifier checks your signature with the aggregate key PK_1 + (your key).
    # TODO: publish a key that makes this sum a key whose secret you know.
    # You can use oracle.add(p, q), oracle.negate(p) and oracle.multiply(scalar, p).
    # For now you publish an ordinary key of your own, so your signature does not fit the sum.
    secret = new_secret()
    my_key = oracle.multiply(secret, generator)
    signature = sign(oracle, secret, message)
    proof = prove(oracle, secret, my_key)
    return my_key, signature, proof
