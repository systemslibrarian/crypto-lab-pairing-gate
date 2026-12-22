import { bls12_381 } from '@noble/curves/bls12-381.js';
import { describe, expect, it, vi } from 'vitest';
import fixture from '../../python/fixtures/rogue-key.json';
import { BLS_POP_PROOF_DST, BLS_SIGNATURE_DST, MAX_MESSAGE_BYTES, hashProofPublicKey, hashSignatureMessage } from '../protocol.ts';
import {
  ACCOUNT_BYTES,
  HELPER_LIMIT,
  KEY_BYTES,
  PROOF_BYTES,
  SCALAR_BYTES,
  SIGNATURE_BYTES,
  createRogueKeyChallenge,
  evaluateRogueKey,
  explainRogueKey,
  newHonestSigner,
  readRogueKeyAnswer,
  type HonestSigner,
  type RogueKeyAnswer,
  type RogueKeyEvaluation,
} from './rogue-key.ts';

// Pairings are slow, and a busy computer makes them slower.
vi.setConfig({ testTimeout: 60_000 });

const { G1, G2, shortSignatures: bls } = bls12_381;

const bytes = (hex: string): Uint8Array => new Uint8Array(hex.match(/../g)!.map((pair) => Number.parseInt(pair, 16)));
const hex = (value: unknown): string => [...(value as Uint8Array)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
const text = (value: string): Uint8Array => new TextEncoder().encode(value);

interface Row { readonly key: string; readonly signature: string; readonly proof: string }
const answer = (row: Row): RogueKeyAnswer => ({ rogueKey: bytes(row.key), signature: bytes(row.signature), proof: bytes(row.proof) });
const fixedSigner = (): HonestSigner => ({ honestKey: bytes(fixture.honest_key), message: text(fixture.message) });
const evaluate = (row: Row, signer = fixedSigner()): Promise<RogueKeyEvaluation> => evaluateRogueKey(answer(row), signer);
const title = async (row: Row): Promise<string> => explainRogueKey(await evaluate(row)).title;

type Game = Awaited<ReturnType<typeof createRogueKeyChallenge>>;
interface Info { readonly generator: Uint8Array; readonly honest_key: Uint8Array; readonly message: Uint8Array }
const info = async (game: Game): Promise<Info> => await game.oracles.info!(null) as unknown as Info;
const play = (game: Game, raw: unknown) => Promise.resolve().then(() => game.finish(game.parseResult(raw)));

/** The attack, written with the free helpers only, as a student writes it. */
async function forge(game: Game, change: 'none' | 'keep the honest key' | 'own key' = 'none') {
  const call = async (name: string, ...args: unknown[]): Promise<Uint8Array> =>
    await game.oracles[name]!(args.length === 1 ? args[0] : args) as Uint8Array;
  const facts = await info(game);
  const { secretKey: t } = bls.keygen();
  const target = await call('multiply', t, facts.generator);
  const honest = change === 'keep the honest key' ? facts.honest_key : await call('negate', facts.honest_key);
  const key = change === 'own key' ? target : await call('add', target, honest);
  const signature = await call('multiply', t, await call('hash_message', facts.message));
  const proof = await call('multiply', t, await call('hash_proof', key));
  return [key, signature, proof];
}

describe('rogue-key: the contract', () => {
  it('uses the sizes of the lab and gives public values only', async () => {
    expect([KEY_BYTES, SIGNATURE_BYTES, PROOF_BYTES, SCALAR_BYTES, HELPER_LIMIT, ACCOUNT_BYTES]).toEqual([96, 48, 48, 32, 64, 8]);
    const game = await createRogueKeyChallenge({ signer: fixedSigner() });
    expect(Object.keys(game.oracles).sort()).toEqual(['add', 'hash_message', 'hash_proof', 'info', 'multiply', 'negate']);
    const facts = await info(game);
    expect(Object.keys(facts).sort()).toEqual(['generator', 'honest_key', 'message']);
    expect(hex(facts.generator)).toBe(fixture.generator);
    expect(hex(facts.honest_key)).toBe(fixture.honest_key);
    expect(new TextDecoder().decode(facts.message)).toBe(fixture.message);
  });

  it('makes a new honest signer and a new message in every game', async () => {
    const signers = await Promise.all(Array.from({ length: 6 }, () => newHonestSigner()));
    expect(new Set(signers.map((signer) => hex(signer.honestKey))).size).toBe(6);
    expect(new Set(signers.map((signer) => hex(signer.message))).size).toBe(6);
    for (const signer of signers) {
      expect(Object.keys(signer).sort()).toEqual(['honestKey', 'message']);
      expect(G2.Point.fromBytes(signer.honestKey).is0()).toBe(false);
      expect(new TextDecoder().decode(signer.message)).toMatch(/^Transfer 1000 ETH to account [0-9a-f]{16}$/);
    }
    const [first, second] = await Promise.all([createRogueKeyChallenge().then(info), createRogueKeyChallenge().then(info)]);
    expect(hex(first.honest_key)).not.toBe(hex(second.honest_key));
    expect(hex(first.message)).not.toBe(hex(second.message));
  });

  it('wipes the honest secret key as soon as its public key exists', async () => {
    const wiped: Uint8Array[] = [];
    const fill = Uint8Array.prototype.fill;
    const spy = vi.spyOn(Uint8Array.prototype, 'fill').mockImplementation(function (this: Uint8Array, ...values) {
      if (this.length === SCALAR_BYTES && values[0] === 0) wiped.push(this.slice());
      return fill.apply(this, values);
    });
    const signer = await newHonestSigner();
    spy.mockRestore();
    expect(wiped.map((secret) => hex(bls.getPublicKey(secret).toBytes()))).toContain(hex(signer.honestKey));
  });
});

describe('rogue-key: values from an independent library and from published vectors', () => {
  it('hashes to the points of RFC 9380 and checks the drand signatures', async () => {
    for (const row of fixture.hash_to_g1_rows.rows) {
      const point = bls.hash(text(row.message), fixture.hash_to_g1_rows.domain).toAffine();
      expect([point.x, point.y].map((value) => value.toString(16).padStart(96, '0'))).toEqual([row.x, row.y]);
    }
    for (const row of fixture.drand_rows) {
      const round = new Uint8Array(8);
      new DataView(round.buffer).setBigUint64(0, BigInt(row.round));
      const message = bls.hash(new Uint8Array(await crypto.subtle.digest('SHA-256', round)), row.domain);
      expect(bls.verify(bytes(row.signature), message, bytes(row.public_key))).toBe(true);
    }
  });

  it('gives the same helper answers as arkworks', async () => {
    expect([BLS_SIGNATURE_DST, BLS_POP_PROOF_DST]).toEqual([fixture.signature_domain, fixture.proof_domain]);
    const game = await createRogueKeyChallenge({ signer: fixedSigner() });
    const { helpers } = fixture;
    const point = bytes(helpers.message_point);
    const honest = bytes(fixture.honest_key);
    const generator = bytes(fixture.generator);
    for (const [name, argument, expected] of [
      ['hash_message', text(fixture.message), helpers.message_point],
      ['hash_message', new Uint8Array(), helpers.empty_message_point],
      ['hash_proof', honest, helpers.honest_key_hashed_for_proof],
      ['negate', point, helpers.message_point_negated],
      ['negate', honest, helpers.honest_key_negated],
      ['add', [point, point], helpers.message_point_doubled],
      ['add', [honest, generator], helpers.honest_key_plus_generator],
      ['add', [honest, bytes(helpers.honest_key_negated)], fixture.bad_points.key_infinity],
      ['multiply', [bytes(fixture.t), point], helpers.t_times_message_point],
      ['multiply', [bytes(fixture.t), generator], helpers.t_times_generator],
      ['multiply', [bytes(fixture.honest_secret), generator], fixture.honest_key],
    ] as const) {
      expect(hex(await game.oracles[name]!(argument)), name).toBe(expected);
    }
  });

  it('reaches the verdicts and aggregate keys of the fixture', async () => {
    for (const row of [fixture.rogue, fixture.control, fixture.own_key, fixture.honest_pair,
      fixture.rogue_with_valid_proof, fixture.rogue_signed_under_proof_domain, fixture.cancelling_key]) {
      const result = await evaluate(row);
      expect(result.naiveAccepts, row.comment).toBe(row.naive_accepts);
      expect(result.popRefuses, row.comment).toBe(!row.proof_accepted);
      expect(hex(result.aggregateKey), row.comment).toBe(row.aggregate_key);
    }
  });
});

describe('rogue-key: the win rule', () => {
  it('is won in fresh games by the rogue key and never without the negation', async () => {
    for (let round = 0; round < 4; round += 1) {
      const attack = await createRogueKeyChallenge();
      expect(await play(attack, await forge(attack))).toMatchObject({ won: true, title: 'Rogue key accepted: you signed alone for both signers' });
      for (const change of ['keep the honest key', 'own key'] as const) {
        const control = await createRogueKeyChallenge();
        expect(await play(control, await forge(control, change))).toMatchObject({ won: false, title: 'The naive verifier refused this signature' });
      }
    }
  });

  it('checks each condition on its own', async () => {
    expect(await evaluate(fixture.rogue)).toMatchObject({ keyIsValid: true, signatureIsPoint: true, aggregateIsInfinity: false, naiveAccepts: true, popRefuses: true, won: true });
    // Condition 2 alone fails: the proof-of-possession check refuses the control key too.
    expect(await evaluate(fixture.control)).toMatchObject({ keyIsValid: true, naiveAccepts: false, popRefuses: true, won: false });
    // Condition 3 alone fails: whoever knows both secret keys can make a valid proof.
    expect(await evaluate(fixture.rogue_with_valid_proof)).toMatchObject({ keyIsValid: true, naiveAccepts: true, popRefuses: false, won: false });
    expect(await evaluate(fixture.honest_pair)).toMatchObject({ keyIsValid: true, naiveAccepts: true, popRefuses: false, won: false });
    expect(await evaluate(fixture.own_key)).toMatchObject({ keyIsValid: true, naiveAccepts: false, popRefuses: false, won: false });
    // The two hash domains are different.
    expect(await evaluate(fixture.rogue_signed_under_proof_domain)).toMatchObject({ naiveAccepts: false, won: false });
    // The signature belongs to this message only.
    expect(await evaluate(fixture.rogue, { ...fixedSigner(), message: text(`${fixture.message}0`) })).toMatchObject({ naiveAccepts: false, won: false });
    // The key must be this honest signer's key.
    expect(await evaluate(fixture.rogue, { ...fixedSigner(), honestKey: bytes(fixture.generator) })).toMatchObject({ naiveAccepts: false, won: false });
  });

  it('accepts only points of the right group as key', async () => {
    const { bad_points: bad, rogue } = fixture;
    for (const key of [bad.key_outside_subgroup, bad.key_not_on_curve, bad.key_infinity, `00${rogue.key.slice(2)}`]) {
      expect(await evaluate({ ...rogue, key }), key).toMatchObject({ keyIsValid: false, aggregateKey: null, naiveAccepts: false, popRefuses: true, won: false });
    }
    for (const signature of [bad.signature_outside_subgroup, bad.signature_not_on_curve]) {
      expect(await evaluate({ ...rogue, signature }), signature).toMatchObject({ keyIsValid: true, signatureIsPoint: false, naiveAccepts: false, won: false });
      // Proof bytes that are no point are refused like every other wrong proof.
      expect(await evaluate({ ...rogue, proof: signature }), signature).toMatchObject({ popRefuses: true, won: true });
    }
    expect(await evaluate({ ...rogue, signature: bad.signature_infinity })).toMatchObject({ signatureIsPoint: true, naiveAccepts: false, won: false });
    expect(await evaluate({ ...rogue, proof: bad.signature_infinity })).toMatchObject({ popRefuses: true });
  });

  it('refuses an aggregate key that is the point at infinity', async () => {
    expect(await evaluate(fixture.cancelling_key)).toMatchObject({ keyIsValid: true, aggregateIsInfinity: true, naiveAccepts: false, popRefuses: true, won: false });
  });

  it('judges with the same library calls as Section D', async () => {
    const aggregate = bls.aggregatePublicKeys([bytes(fixture.honest_key), bytes(fixture.rogue.key)]);
    expect(bls.verify(bytes(fixture.rogue.signature), hashSignatureMessage(bls, text(fixture.message)), aggregate)).toBe(true);
    expect(bls.verify(bytes(fixture.rogue.proof), hashProofPublicKey(bls, bytes(fixture.rogue.key)), bytes(fixture.rogue.key))).toBe(false);
  });
});

describe('rogue-key: every explanation', () => {
  it('names the first condition that failed', async () => {
    const { bad_points: bad, rogue } = fixture;
    expect(await title(rogue)).toBe('Rogue key accepted: you signed alone for both signers');
    expect(await title({ ...rogue, key: bad.key_infinity })).toBe('Your public key is not a valid key');
    expect(await title(fixture.cancelling_key)).toBe('The aggregate key is the point at infinity');
    expect(await title(fixture.control)).toBe('The naive verifier refused this signature');
    expect(await title(fixture.rogue_with_valid_proof)).toBe('The proof-of-possession check accepted your key');
  });

  it('says what the proof-of-possession check decided', async () => {
    const detail = async (row: Row): Promise<string> => explainRogueKey(await evaluate(row)).detail;
    const { rogue, bad_points: bad } = fixture;
    expect(await detail(rogue)).toMatch(/honest signer signed nothing.*check refused your key/);
    expect(await detail({ ...rogue, key: bad.key_not_on_curve })).toMatch(/point in G₂, and not the point at infinity/);
    expect(await detail(fixture.control)).toMatch(/valid for the aggregate key PK₁ \+ PK₂.*did not pass the proof-of-possession check/);
    expect(await detail(fixture.own_key)).toMatch(/valid for the aggregate key PK₁ \+ PK₂.*Your key passed the proof-of-possession check/);
    expect(await detail({ ...rogue, signature: bad.signature_not_on_curve })).toMatch(/^The 48 signature bytes are not a point in G₁/);
    expect(await detail(fixture.cancelling_key)).toMatch(/cancelled completely.*did not pass/);
    expect(await detail({ ...fixture.cancelling_key, proof: fixture.cancelling_key.valid_proof })).toMatch(/cancelled completely.*Your key passed/);
    expect(await detail(fixture.rogue_with_valid_proof)).toMatch(/proof of possession is valid too/);
  });
});

describe('rogue-key: wrong answers and misuse are errors', () => {
  const good = () => [bytes(fixture.rogue.key), bytes(fixture.rogue.signature), bytes(fixture.rogue.proof)] as const;

  it('reads three bytes values of the right length and nothing else', () => {
    const [key, signature, proof] = good();
    expect(readRogueKeyAnswer([key, signature, proof])).toEqual({ rogueKey: key, signature, proof });
    for (const wrong of [null, 7, 'text', key, [], [key, signature], [key, signature, proof, proof], { message: key, tag: signature }]) {
      expect(() => readRogueKeyAnswer(wrong)).toThrow('must return three bytes values');
    }
    expect(() => readRogueKeyAnswer([fixture.rogue.key, signature, proof])).toThrow('Value 1, your public key, must be bytes');
    expect(() => readRogueKeyAnswer([key, null, proof])).toThrow('Value 2, the signature, must be bytes');
    expect(() => readRogueKeyAnswer([key, signature, 1])).toThrow('Value 3, the proof, must be bytes');
    expect(() => readRogueKeyAnswer([signature, signature, proof])).toThrow('Wrong length: your public key must be exactly 96 bytes, but it has 48 bytes.');
    expect(() => readRogueKeyAnswer([key, key, proof])).toThrow('Wrong length: the signature must be exactly 48 bytes, but it has 96 bytes.');
    expect(() => readRogueKeyAnswer([key, signature, proof.slice(1)])).toThrow('Wrong length: the proof must be exactly 48 bytes, but it has 47 bytes.');
  });

  it('refuses wrong arguments in every helper, and the refusal ends the game', async () => {
    const [key, point] = good();
    const { bad_points: bad } = fixture;
    const one = new Uint8Array(32).fill(1);
    const order = bytes('73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001');
    for (const [name, argument, message] of [
      ['info', 'key', 'nothing between the parentheses'],
      ['add', null, 'Call it like this: oracle.add(p, q)'],
      ['add', key, 'Call it like this: oracle.add(p, q)'],
      ['add', [key, key, key], 'Call it like this: oracle.add(p, q)'],
      ['add', [key, 'q'], 'A point must be bytes'],
      ['add', [key, point], 'two points of the same group'],
      ['add', [point, key], 'two points of the same group'],
      ['add', [key.slice(1), key], 'but you sent 95 bytes'],
      ['negate', null, 'A point must be bytes. Call it like this: oracle.negate(p)'],
      ['negate', new Uint8Array(), 'but you sent 0 bytes'],
      ['negate', bytes(bad.key_not_on_curve), 'These 96 bytes are not a point in G₂.'],
      ['negate', bytes(bad.key_outside_subgroup), 'These 96 bytes are not a point in G₂.'],
      ['negate', bytes(bad.signature_not_on_curve), 'These 48 bytes are not a point in G₁.'],
      ['multiply', key, 'Call it like this: oracle.multiply(scalar, p)'],
      ['multiply', [5, key], 'The scalar must be 32 bytes'],
      ['multiply', [one.slice(1), key], 'The scalar must be 32 bytes'],
      ['multiply', [new Uint8Array(32), key], 'from 1 to r - 1'],
      ['multiply', [order, key], 'from 1 to r - 1'],
      ['multiply', [one, null], 'A point must be bytes'],
      ['hash_message', fixture.message, 'The message must be bytes, at most 4096'],
      ['hash_message', new Uint8Array(MAX_MESSAGE_BYTES + 1), 'The message must be bytes, at most 4096'],
      ['hash_proof', null, 'The public key must be 96 bytes'],
      ['hash_proof', point, 'The public key must be 96 bytes'],
    ] as const) {
      const game = await createRogueKeyChallenge({ signer: fixedSigner() });
      await expect(game.oracles[name]!(argument), `${name}: ${message}`).rejects.toThrow(message);
      await expect(game.oracles.info!(null)).rejects.toThrow('This game has ended');
      await expect(play(game, good())).rejects.toThrow('This game has ended');
    }
  });

  it('accepts the limits themselves', async () => {
    const game = await createRogueKeyChallenge({ signer: fixedSigner() });
    const last = bytes('73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000');
    const one = new Uint8Array(32);
    one[31] = 1;
    expect(hex(await game.oracles.multiply!([last, bytes(fixture.honest_key)]))).toBe(fixture.helpers.honest_key_negated);
    expect(hex(await game.oracles.multiply!([one, bytes(fixture.honest_key)]))).toBe(fixture.honest_key);
    expect(await game.oracles.hash_message!(new Uint8Array(MAX_MESSAGE_BYTES))).toHaveLength(48);
    expect(hex(await game.oracles.negate!(bytes(fixture.bad_points.signature_infinity)))).toBe(fixture.bad_points.signature_infinity);
    expect(G1.Point.fromBytes(bytes(fixture.bad_points.signature_infinity)).is0()).toBe(true);
    await expect(game.oracles.info!([])).resolves.toBeTruthy();
  });

  it('counts info and every helper against one limit', async () => {
    const point = bytes(fixture.helpers.message_point);
    const two = new Uint8Array(32);
    two[31] = 2;
    for (const [name, argument] of [
      ['info', null],
      ['add', [point, point]],
      ['negate', point],
      ['multiply', [two, point]],
      ['hash_message', new Uint8Array()],
      ['hash_proof', bytes(fixture.generator)],
    ] as const) {
      // Every method uses up one of the 64 calls, and every method is refused after them.
      const mixed = await createRogueKeyChallenge({ signer: fixedSigner() });
      await mixed.oracles[name]!(argument);
      for (let call = 1; call < HELPER_LIMIT; call += 1) await mixed.oracles.info!(null);
      await expect(mixed.oracles.info!(null), name).rejects.toThrow('at most 64 calls');
      const full = await createRogueKeyChallenge({ signer: fixedSigner() });
      for (let call = 0; call < HELPER_LIMIT; call += 1) await full.oracles.info!(null);
      await expect(full.oracles[name]!(argument), name).rejects.toThrow('at most 64 calls');
    }
  });
});

describe('rogue-key: the record after the game', () => {
  it('states both verdicts and no secret', async () => {
    const game = await createRogueKeyChallenge({ signer: fixedSigner() });
    const outcome = await play(game, [bytes(fixture.rogue.key), bytes(fixture.rogue.signature), bytes(fixture.rogue.proof)]);
    expect(outcome.record).toEqual({
      exercise: 'rogue-key',
      honest_key: fixture.honest_key,
      message: fixture.message,
      your_key: fixture.rogue.key,
      signature: fixture.rogue.signature,
      proof: fixture.rogue.proof,
      key_is_valid: true,
      aggregate_key: fixture.rogue.aggregate_key,
      naive_verifier: 'accept',
      proof_of_possession_check: 'refuse',
    });
    const second = await createRogueKeyChallenge({ signer: fixedSigner() });
    const lost = await play(second, [bytes(fixture.bad_points.key_infinity), bytes(fixture.own_key.signature), bytes(fixture.own_key.proof)]);
    expect(lost.record).toMatchObject({ key_is_valid: false, aggregate_key: null, naive_verifier: 'refuse', proof_of_possession_check: 'refuse' });
    const third = await createRogueKeyChallenge({ signer: fixedSigner() });
    expect((await play(third, [bytes(fixture.own_key.key), bytes(fixture.own_key.signature), bytes(fixture.own_key.proof)])).record)
      .toMatchObject({ naive_verifier: 'refuse', proof_of_possession_check: 'accept' });
  });
});
