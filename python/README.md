# Pairing Gate Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-pairing-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/rogue_key.py` and read it. The top half has three small helpers: a new
   secret key, an ordinary BLS signature and a proof of possession. The bottom half, `forge`,
   is yours.
2. Run it. It publishes an ordinary key of its own and signs with that key's secret, so it
   wins no games yet.

   ```sh
   python3 run_game.py starters/rogue_key.py
   ```

3. Change `forge` until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

An honest signer has published the public key PK_1 (PK₁ on the page). You publish the second
public key, PK_2, last. The naive verifier adds the two keys and checks one signature with the
sum PK_1 + PK_2. The honest signer signs nothing.

| Your program receives | It must return |
| --- | --- |
| `oracle.info()["generator"]`: the generator of G2, 96 bytes | your public key PK_2, a point in G2, 96 bytes |
| `oracle.info()["honest_key"]`: PK_1, 96 bytes | a signature on the message, a point in G1, 48 bytes |
| `oracle.info()["message"]`: the message, bytes | your proof of possession for PK_2, a point in G1, 48 bytes |

End `forge` with `return rogue_key, signature, proof`.

`oracle` is the object that your program receives. It also does the curve arithmetic for you.
Points go in and come out as bytes, 48 for G1 and 96 for G2. A scalar is a number from 1 to
r - 1, sent as 32 bytes, big-endian, where r is the number of points in each group (`R` in the
starter).

| Helper | What it returns |
| --- | --- |
| `oracle.add(p, q)` | the point p + q; both points must be in the same group |
| `oracle.negate(p)` | the point -p |
| `oracle.multiply(scalar, p)` | the point scalar · p |
| `oracle.hash_message(message)` | the point H(message) in G1; a signature is secret · H(message) |
| `oracle.hash_proof(public_key)` | the point in G1 that a proof of possession signs |

Every game makes a new honest key pair and a new message. You win a game when

1. your key is a point in G2, and not the point at infinity,
2. the naive verifier accepts your signature with the aggregate key PK_1 + PK_2, and
3. the proof-of-possession check refuses your key.

The third condition turns the defence on. A verifier that asks for a proof of possession checks
each key before it adds the keys, so a refused key never enters the sum. The proof is a
signature on the public key itself, made with the secret key of that public key.

The proof-of-possession check refuses every wrong proof, even for an ordinary key. So the
refusal alone does not show that the defence works. Ask yourself why you cannot make a valid
proof for the key you publish.

You may make up to 64 helper calls per game, `oracle.info()` included, and you return one
answer. A wrong type, a wrong length or a call over the limit ends the game as an error.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games. One game takes about a second, because the pairing is
written in plain Python.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/rogue_key.py`: the program for you to finish.
- `solutions/rogue_key.py`: one worked answer. Try it yourself first.
- `oracle.py`: the honest signer, both checks and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the curve and pairing code that judges your answer, and small helper functions.
  You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The curve code here is a slow teaching program. Never use it for a real key.
