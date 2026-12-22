"""Sign alone for a set of two signers: the rogue key attack.

The honest signer has published PK_1 and signs nothing. You publish the second key last, so
you can choose it after you have seen PK_1.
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


# ---- the attack ----

def forge(oracle) -> tuple[bytes, bytes, bytes]:
    info = oracle.info()

    # 1. Choose the secret key t that the aggregate key should have. Its public key is t*G2,
    #    where G2 stands for the generator.
    t = new_secret()
    target = oracle.multiply(t, info["generator"])

    # 2. Publish t*G2 - PK_1. The verifier adds PK_1, so PK_1 cancels and the
    #    aggregate key is exactly t*G2.
    rogue_key = oracle.add(target, oracle.negate(info["honest_key"]))

    # 3. You know the secret key of the aggregate key, so an ordinary signature is enough.
    signature = sign(oracle, t, info["message"])

    # 4. The secret key of rogue_key itself is t - sk_1, and you do not know sk_1.
    #    So the best proof you can make uses t, and the proof-of-possession check refuses it.
    proof = prove(oracle, t, rogue_key)
    return rogue_key, signature, proof
