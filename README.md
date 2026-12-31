# crypto-lab-pairing-gate

## Curve status · Dec 2026

Reviewed **31 December 2026**. These entries record policy and advisory status. They do not disclose an attack.

### OFFICIAL ACTION

- **U.S. joint statement · 30 December:** ODNI, ONCD, NSA, CISA and NIST list what to move to post-quantum cryptography first. **Mitigate immediately:** DSA, deprecated Diffie–Hellman groups (such as IKE groups 22, 23 and 24) and **pairing-based cryptography**. **Transition quickly:** prime-field elliptic curves other than **P-384 and P-521**, such as P-256 and Ed25519. The statement publishes no attack, cost, or security level, and does not mention RSA. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
- **NIST transition dates · 30 December:** These replace the dates in SP 800-131A and IR 8547. Elliptic curves smaller than 384 bits, including P-256 and Ed25519, are **deprecated now** and **disallowed after 2027**, except to verify signatures and recompute keys for information already protected. RSA, P-384 and P-521 are **deprecated after 2028**. NIST plans to disallow quantum-vulnerable public-key algorithms generally **after 2032**. The tables do not list X25519, secp256k1, pairings or hybrids by name. [NIST overview](https://csrc.nist.gov/projects/crypto-transitions) · [timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines)
- **NSA · 2 December:** National Security Systems must accelerate their move to post-quantum cryptography. The advisory's inventory step flags elliptic curves other than **P-384 and P-521** for ECDH or ECDSA, and separately flags EdDSA and pairing-based cryptography. Those two exceptions apply to that inventory wording; they are not post-quantum protection. **RSA-3072 or P-384** are named as interim classical roots. [NSA press release][nsa] · [advisory, §§1–3][nsa-pdf]
- **Chrome · 3 December, clarified 11 December:** From **15 March 2027**, Chrome intends to reject chains to a **Chrome Root Store** root if **any CA key**, including an intermediate, uses **ECDSA P-256 (secp256r1)**. Affected sites will show a full-page certificate warning. Replacement chains must have no P-256 CA key; CNSA 1.0 compliance is preferred. **Leaf P-256 keys are encouraged to migrate but are not blocked by this rule. Locally trusted private PKIs are excluded.** Chrome recommends hybrid **X25519MLKEM768** and plans Merkle Tree Certificate support in early 2027. It identifies no specific finding behind this policy. [Chrome announcement][chrome] · [Root Program scope][chrome-scope]
- **Ethereum Foundation · 6 December:** “BN254 should now be treated as insecure, including against classical, non-quantum attackers.” The warning publishes no attack, cost, or security level. It states that Ethereum L1 and ordinary wallets are unaffected. [EF warning][ef]

### REPORTED

The **New York Times** reported on 7 December that an unnamed source described a weakness in a weaker form of elliptic-curve cryptography. The curve was not named. Neither AI lab has confirmed that detail. [Original report][nyt] · [NYT reporting republished by the Inquirer, 8 December][nyt-copy]

### NOT NAMED

**Anthropic and OpenAI's 5 December joint statement** says tests of unreleased models found weaknesses in some internet cryptography. It names no affected curve or algorithm. **secp256k1 and BLS12-381 are not named as affected curves in that statement or the EF warning.** The 30 December statement names neither, but its categories cover both: BLS12-381 is a pairing curve, and secp256k1 is a prime-field curve other than P-384 or P-521. “Not named” is not a security guarantee. [Joint statement][joint]

## What It Is

crypto-lab-pairing-gate implements the minimal-signature-size Proof-of-Possession BLS ciphersuite over BLS12-381, with 48-byte G1 signatures and 96-byte G2 public keys. A bilinear pairing `e: G1 × G2 → GT` satisfies `e(aP, bQ) = e(P, Q)^(ab)` and makes the signature verification equation possible. For same-message aggregation, collecting n signatures and public keys takes O(n) point additions; the resulting constant-size aggregate has a final verification equation with two pairing terms. The live aggregate is an honest-key classroom example whose keys are generated internally; production use of the draft's proof-of-possession scheme requires validated inputs and a valid proof for every participant before the fast aggregate check. The original BLS construction proves signature security from a computational Diffie-Hellman variant in a random-oracle model, while the current CFRG specification remains an Internet-Draft. BLS12-381 is a type-3 pairing, so G1 and G2 are distinct and are not interchangeable even though separately specified ciphersuites can reverse their roles. It targets roughly 128-bit classical security and has no post-quantum security because Shor's algorithm breaks the underlying discrete-log problem. After the exhibits, a Python Challenge lets students write the rogue-key attack themselves and measure how often it works: they publish their key last and sign alone for a set that includes an honest signer, and then the proof-of-possession check refuses their key.

**December 2026 scope.** **OFFICIAL ACTION:** the Ethereum Foundation's BN254 advisory includes attackers using ordinary computers. **NOT NAMED:** BLS12-381 is not named as affected in that warning or the AI labs' joint statement. On 30 December 2026, U.S. agencies put pairing-based cryptography, which includes BLS12-381, in the group to mitigate immediately. Its classical security target is a design goal, not a guarantee of present security. The dated notice above records the separate policy and advisory facts.

## When to Use It

- Use BLS signatures when you need to aggregate many signatures on the same message into one — consensus protocols, threshold schemes, and multi-party attestations.
- Use BLS12-381 specifically when your application requires pairing-based ZK-SNARK verification (Groth16) alongside signature operations.
- Do not use BLS when signature verification speed is critical for a single signer — Ed25519 is significantly faster for individual signatures.
- Do not use naive BLS aggregation without Proof of Possession or equivalent rogue key protection — the rogue key attack allows an attacker to forge aggregate signatures.
- Do not use BLS for post-quantum security — BLS12-381 has no post-quantum security. Shor's algorithm recovers the private key from any public key in polynomial time on a cryptographically relevant quantum computer (CRQC). Fault tolerance controls errors. Q-Day for BLS also requires a machine with the capacity and speed to compromise real keys in practice.
- Do NOT use this implementation in production — it is a browser teaching demo; use a vetted BLS library (e.g. blst) for real deployments.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-pairing-gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/)**

Generate BLS keypairs, sign messages, and verify signatures using real BLS12-381 arithmetic via `@noble/curves`. The exhibits, in order:

1. **Bilinearity playground** — two scalar sliders `a` and `b`. Watch four different-looking computations `e(aP, bQ)`, `e(P, Q)^ab`, `e(abP, Q)`, and `e(P, abQ)` all land on the *same* G_T element, computed live, with a full 576-byte reveal so the equality is airtight rather than a matching prefix. This is the load-bearing property the rest of the demo rests on, made draggable.
2. **What is a pairing** — the three groups (G₁/G₂/G_T), the three defining properties, and a "gory details" expandable covering the field tower, embedding degree, and Ate pairing for readers who want the machinery.
3. **Sign / verify** — generate a keypair, sign an arbitrary message, and verify the pairing equation `e(σ, G₂) = e(H, PK)` by showing both sides as full byte strings that literally match (with a full 576-byte reveal and a byte-count match indicator). A plain-language *hash-to-curve* aside explains how a message becomes a point on the curve. Tamper with the signature to watch the check fail, first differing nibble highlighted.
4. **Aggregation** — a signer-count slider (2–100) generates all keypairs and signatures, then a mechanism diagram shows the O(n) point-addition sums σ_agg and PK_agg before the final two-term pairing equation. Changing the count or message retires in-flight work so an old result cannot regain authority.
5. **Rogue-key attack & defenses** — a live naive-aggregation forgery, then a proof under the CFRG draft's distinct `BLS_POP_…` domain rejects the rogue key, plus message augmentation and hash-to-scalar defenses.
6. **Where pairings appear** — production deployments (Ethereum, Zcash, DFINITY, Filecoin) and a size comparison table, with a note explaining the short-signature variant tradeoff (48-byte signatures in G₁, 96-byte keys in G₂).
7. **Challenge** — a Python workspace in the page where you write the rogue-key attack of exhibit 5 yourself and measure it on fresh games.

## Challenge: publish a rogue key and sign alone

The last part of the page is a Python workspace (Forge, Advanced). Your program `def forge(oracle) -> tuple[bytes, bytes, bytes]:` runs in the page, once per game, from a fresh start. [MuSig Gate](https://systemslibrarian.github.io/crypto-lab-musig-gate/#challenge) has the same idea for Schnorr signatures.

- **What it receives.** `oracle.info()` returns `generator` (the generator of G₂, 96 bytes), `honest_key` (the honest signer's public key PK₁, 96 bytes) and `message` (bytes). Every game makes a new honest key pair and a new message, and wipes the honest secret key as soon as PK₁ exists. The honest signer signs nothing.
- **Helpers.** `oracle.add(p, q)`, `oracle.negate(p)`, `oracle.multiply(scalar, p)`, `oracle.hash_message(message)` and `oracle.hash_proof(public_key)` call the lab's own curve library. Points are compressed bytes, 48 for G₁ and 96 for G₂. A scalar is 32 bytes, big-endian. All helpers are free, up to 64 calls per game with `oracle.info()` included.
- **What it returns.** `return rogue_key, signature, proof`: your public key PK₂, published last (96 bytes), one signature on the message (48 bytes) and a proof of possession for PK₂ (48 bytes).
- **How a game is won.** PK₂ must be a point in G₂ and not the point at infinity. The naive verifier, which adds PK₁ + PK₂ and checks one signature, must accept. The proof-of-possession check must refuse PK₂. It refuses every wrong proof, so the refusal alone does not show that the defence works; the panel asks the student why no valid proof can be made. Both checks use the same library calls as exhibit 5. A wrong shape, a wrong length, a wrong helper argument or a 65th call ends the game as an error, never as a win.
- **Predicted results.** The worked solution publishes `t · G₂ − PK₁` and signs with `t`: it wins every game (10 of 10). The starter publishes an ordinary key of its own, and the control is the solution without the negation. Both lose every game: their aggregate key has the secret key `sk₁ + t` or `2·sk₁ + t`, not `t`. A program without the idea would have to forge a BLS signature of the honest signer, so its chance is negligible.
- **The Python kit** (`pairing-gate-python-kit.zip`, built from `python/`) plays the same game on your own computer with Python 3.10 or newer: `python3 run_game.py starters/rogue_key.py`. Its `oracle.py` and `labkit/bls12381.py` are a separate Python version of the game, with the pairing in plain Python for this classroom game only.
- **The fixture** `python/fixtures/rogue-key.json` was computed with the arkworks Rust library, and every hash was computed again with py_ecc. A later check of every value with the blst C library gave the same results. It also holds the five published hash-to-curve results of RFC 9380 Appendix J.9.1 and three published signatures of the drand random beacon. The page tests and the kit tests both reproduce it.

## What Can Go Wrong

- **Rogue key attack:** without Proof of Possession, an attacker who registers a maliciously computed public key can forge an aggregate signature that passes verification using only their own private key.
- **Subgroup membership checks:** points presented as G1 or G2 elements must be checked for subgroup membership before use — skipping this check can allow small-subgroup attacks.
- **Domain separation and mixed messages:** protocols must use the ciphersuite's exact domain-separation tags. Same-message aggregation has a two-term final equation after O(n) additions; distinct-message aggregate verification requires a term per message.
- **Implementation bugs in hash-to-curve:** RFC 9380 specifies the hash-to-curve procedure; non-compliant implementations produce points that may not match across libraries.
- **Post-quantum exposure:** BLS12-381 has no quantum resistance. Once a CRQC exists, any deployed key becomes forgeable and previously recorded signatures lose non-repudiation; migrating to a post-quantum signature scheme is the only mitigation.

## Real-World Usage

- **Ethereum proof-of-stake consensus:** validators are assigned to committees and each active validator attests once per epoch. Ethereum uses 48-byte G1 public keys and 96-byte G2 signatures, the opposite orientation from this demo; its deposit signature covers a domain-separated `DepositMessage`, not the CFRG draft's `PopProve(PK)` input.
- **Zcash Sapling:** BLS12-381 was designed for Zcash's Groth16 zk-SNARK verifier, where pairing equations check proof validity.
- **Internet Computer (DFINITY):** uses BLS threshold signatures for chain-key cryptography, enabling deterministic randomness beacons and cross-subnet message authentication.
- **Filecoin:** a block's `BLSAggregate` covers included BLS-signed message CIDs under their sending actors' keys; the block producer's own header signature is separate.
- **Ethereum EIP-2537:** adds BLS12-381 precompiles to the EVM, enabling smart contracts to verify BLS signatures and pairings on-chain.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-pairing-gate
cd crypto-lab-pairing-gate
npm ci
npm run dev
```

`npm test` checks the BLS12-381 G1 hash-to-curve coordinates against
[RFC 9380 Appendix J.9.1](https://www.rfc-editor.org/rfc/rfc9380.html#appendix-J.9.1)
using that vector's stated suite and DST. It also checks the exact, distinct
signature and proof-of-possession domains from
[draft-irtf-cfrg-bls-signature-07](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/),
the pairing identity, aggregate verification, rogue-key rejection, input bounds,
and stale-operation retirement. CI additionally enforces workflow policy,
mutation evidence, the production build, and browser accessibility and behavior.

## Build & Verify

```bash
npm run check                     # types, then every unit test
npm run build                     # reading list, types and production build
npm run test:a11y                 # every browser test, in Chromium
npm run test:mutations            # deliberate mistakes in the exhibits
npm run test:challenge-mutations  # deliberate mistakes in the Challenge
```

- `npm test` runs the 19 tests of the Python kit (`npm run test:python`), then `npm run test:unit`: the 14 tests in `tests/` with `tsx`, and after them the 18 Challenge tests in `src/challenge/` with Vitest.
- `npm run test:a11y` runs all 28 browser tests. 15 of them are in `e2e/challenge.spec.ts`: they run the starter, the control and the solution in the page's own Python, programs that break a rule, shared links and axe at three widths. The accessibility gate also scans a finished and a stopped Challenge.
- `npm run test:challenge-mutations` applies the 59 deliberate mistakes in `scripts/challenge-mutations.mjs` one at a time and requires the named test to fail for each. `mutation-evidence-challenge.json` records the last complete run.

## Curve status sources

- [Curve status · Dec 2026 — shared dated notice and source links](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md).
- [Ethereum Foundation, BN254 security warning (6 December 2026)](https://blog.ethereum.org/2026/12/06/bn254-security-warning) — **OFFICIAL ACTION**; BLS12-381 is **NOT NAMED** in this warning.

[nsa]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
[nsa-pdf]: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
[nsa-copy]: https://omb.report/downloads/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-national-security-systems-national-security-agency-central-security-service-press-relea/pdf
[chrome]: https://blog.google/security/keeping-https-connections-safe-in-chrome/
[chrome-scope]: https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
[ef]: https://blog.ethereum.org/2026/12/06/bn254-security-warning
[nyt]: https://www.nytimes.com/2026/12/07/us/politics/nsa-encryption-ai.html
[nyt-copy]: https://www.inquirer.com/news/nation-world/ai-national-security-break-encryption-elliptic-curve-cryptography-anthropic-openai-china-20261208.html
[joint]: https://www.anthropic.com/news/joint-statement-cryptography

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **BLS signature construction.** Dan Boneh, Ben Lynn, Hovav Shacham. Short Signatures from the Weil Pairing. ASIACRYPT 2001, pp. 514–532, 2001. [doi:10.1007/3-540-45682-1_30](https://doi.org/10.1007/3-540-45682-1_30). The original short-signature construction paper.
- **Hash-to-curve component.** A. Faz-Hernandez, S. Scott, N. Sullivan, R. S. Wahby, C. A. Wood. Hashing to Elliptic Curves. RFC 9380, RFC Editor, 2023. [doi:10.17487/RFC9380](https://doi.org/10.17487/RFC9380). The mapping and interoperability specification for the local hash-to-curve component.
- **Original aggregate-signature construction.** Dan Boneh, Craig Gentry, Ben Lynn, Hovav Shacham. Aggregate and Verifiably Encrypted Signatures from Bilinear Maps. EUROCRYPT 2003, LNCS 2656, pp. 416–432, 2003. [doi:10.1007/3-540-39200-9_26](https://doi.org/10.1007/3-540-39200-9_26). The original aggregate-signature construction grounds the aggregation lesson. Its original model is distinct from the current proof-of-possession ciphersuite; the lab’s stated input-validation and proof requirements remain necessary.
- **Rogue-key attacks and proofs of possession.** Thomas Ristenpart, Scott Yilek. The Power of Proofs-of-Possession: Securing Multiparty Signatures against Rogue-Key Attacks. EUROCRYPT 2007, pp. 228–245, 2007. [doi:10.1007/978-3-540-72540-4_13](https://doi.org/10.1007/978-3-540-72540-4_13). Rogue-key attacks on multiparty signatures and the proof-of-possession defense, in which each signer proves it knows the secret key behind the public key it registers: the attack of Section D and the Challenge, and the defense that refuses the Challenge's rogue key.
- **Rogue-key-resistant BLS multi-signatures.** Dan Boneh, Manu Drijvers, Gregory Neven. Compact Multi-Signatures for Smaller Blockchains. ASIACRYPT 2018, LNCS 11273, pp. 435–464, 2018. [doi:10.1007/978-3-030-03329-3_15](https://doi.org/10.1007/978-3-030-03329-3_15). BLS multi-signatures for blockchains that resist rogue keys without proofs of possession by weighting each public key with a hash of the whole key set, the approach of the third defense in Section D3.
- **Pairing reduction of elliptic-curve discrete logs.** Alfred J. Menezes, Tatsuaki Okamoto, Scott A. Vanstone. Reducing Elliptic Curve Logarithms to Logarithms in a Finite Field. STOC 1991, pp. 80–89, 1991. [doi:10.1145/103418.103434](https://doi.org/10.1145/103418.103434). Uses the Weil pairing to move an elliptic-curve discrete logarithm into the multiplicative group of an extension field, where subexponential index-calculus methods apply when the embedding degree k is small: why the embedding degree k = 12 listed in Section A4 matters to the curve's security.
- **Key sizes for pairing-friendly curves.** Razvan Barbulescu, Sylvain Duquesne. Updating Key Size Estimations for Pairings. Journal of Cryptology 32(4), pp. 1298–1336, 2019. [doi:10.1007/s00145-018-9280-5](https://doi.org/10.1007/s00145-018-9280-5). Revises the key sizes that pairing-friendly curves need after progress in number field sieve attacks on discrete logarithms in the pairing's target field, the background to Section A4's approximately 128-bit classical target, which the lab calls a design goal rather than a guarantee.
- **Identity-based encryption comparison.** Dan Boneh, Matt Franklin. Identity-Based Encryption from the Weil Pairing. CRYPTO 2001, LNCS 2139, pp. 213–229, 2001. [doi:10.1007/3-540-44647-8_13](https://doi.org/10.1007/3-540-44647-8_13). A foundational comparison application of pairings to identity-based encryption, linked through the related IBE lab. This page implements BLS signing rather than the Boneh–Franklin encryption protocol.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [IBE Gate](https://systemslibrarian.github.io/crypto-lab-ibe-gate/)
- [MuSig Gate](https://systemslibrarian.github.io/crypto-lab-musig-gate/)
- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)
- [Ed25519 Forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/)
- [ZK Proof Lab](https://systemslibrarian.github.io/crypto-lab-zk-proof-lab/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
