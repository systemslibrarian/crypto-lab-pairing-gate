/**
 * Challenge game: publish a rogue key last, then sign alone for a set that includes an
 * honest signer.
 *
 * Every game makes a new honest key pair and a new message. The honest secret key is wiped
 * as soon as its public key exists, and the honest signer signs nothing. The student returns
 * a public key, a signature and a proof of possession. The answer is judged with the calls
 * that Section D of the page makes: the lab's library adds the two keys and checks the
 * pairing equation, and `hashProofPublicKey` gives the point that a proof must sign.
 * Nothing here re-implements the curve, the hash or the pairing.
 */

import {
  createBudgetedGame,
  hexString,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { MAX_MESSAGE_BYTES, hashProofPublicKey, hashSignatureMessage } from '../protocol.ts';

/** A public key: one compressed G₂ point. */
export const KEY_BYTES = 96;
/** A signature: one compressed G₁ point. */
export const SIGNATURE_BYTES = 48;
/** A proof of possession: also one compressed G₁ point. */
export const PROOF_BYTES = 48;
/** A scalar is a number that multiplies a point, such as a secret key: 32 bytes, big-endian. */
export const SCALAR_BYTES = 32;
/** All helper calls of one game together, `oracle.info()` included. */
export const HELPER_LIMIT = 64;
/** Fresh random bytes in every message, shown as hexadecimal text. */
export const ACCOUNT_BYTES = 8;

/**
 * The curve library is large, so it is loaded when the first game starts and not with the
 * page. The rest of the lab loads the same file in the same way.
 */
const loadCurve = async () => (await import('@noble/curves/bls12-381.js')).bls12_381;

/** One game's public values. The honest signer's secret key is not kept. */
export interface HonestSigner {
  readonly honestKey: Uint8Array;
  readonly message: Uint8Array;
}

export interface RogueKeyAnswer {
  readonly rogueKey: Uint8Array;
  readonly signature: Uint8Array;
  readonly proof: Uint8Array;
}

export interface RogueKeyEvaluation {
  /** The returned key is a G₂ point in the right subgroup, and not the point at infinity. */
  readonly keyIsValid: boolean;
  /** The returned signature is a G₁ point. */
  readonly signatureIsPoint: boolean;
  /** PK₁ + PK₂, or null when the returned key is not valid. */
  readonly aggregateKey: Uint8Array | null;
  /** PK₁ + PK₂ is the point at infinity. */
  readonly aggregateIsInfinity: boolean;
  /** The naive verifier accepts the signature for the set of both signers. */
  readonly naiveAccepts: boolean;
  /** The proof-of-possession check refuses the returned key. */
  readonly popRefuses: boolean;
  readonly won: boolean;
}

/** A new honest signer and a new message that the honest signer never sees. */
export async function newHonestSigner(): Promise<HonestSigner> {
  const { shortSignatures: bls } = await loadCurve();
  const { secretKey, publicKey } = bls.keygen();
  secretKey.fill(0);
  const account = hexString(globalThis.crypto.getRandomValues(new Uint8Array(ACCOUNT_BYTES)));
  return {
    honestKey: publicKey.toBytes(),
    message: new TextEncoder().encode(`Transfer 1000 ETH to account ${account}`),
  };
}

/** Judge one answer and state each win condition separately. */
export async function evaluateRogueKey(answer: RogueKeyAnswer, signer: HonestSigner): Promise<RogueKeyEvaluation> {
  const { G2, shortSignatures: bls } = await loadCurve();
  let key: ReturnType<typeof bls.getPublicKey> | null = null;
  try {
    const point = G2.Point.fromBytes(answer.rogueKey);
    if (!point.is0()) key = point;
  } catch {
    // Not a point of G₂: the key stays null and no verifier uses it.
  }
  let signatureIsPoint = true;
  try {
    bls.Signature.fromBytes(answer.signature);
  } catch {
    signatureIsPoint = false;
  }

  // The naive verifier: add the two keys, then check one signature. It asks for no proof.
  const aggregate = key && bls.aggregatePublicKeys([signer.honestKey, key]);
  const naiveAccepts = aggregate !== null
    && bls.verify(answer.signature, hashSignatureMessage(bls, signer.message), aggregate);

  // The defence: a key enters the set only with a valid proof of possession.
  const popRefuses = key === null
    || !bls.verify(answer.proof, hashProofPublicKey(bls, answer.rogueKey), key);

  return {
    keyIsValid: key !== null,
    signatureIsPoint,
    aggregateKey: aggregate && aggregate.toBytes(),
    aggregateIsInfinity: aggregate !== null && aggregate.is0(),
    naiveAccepts,
    popRefuses,
    won: naiveAccepts && popRefuses,
  };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainRogueKey(result: RogueKeyEvaluation): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Rogue key accepted: you signed alone for both signers',
      detail: 'The naive verifier accepted your signature for PK₁ + PK₂, and the honest signer signed nothing. The proof-of-possession check refused your key, so with that check your key never enters the set.',
    };
  }
  if (!result.keyIsValid) {
    return {
      title: 'Your public key is not a valid key',
      detail: 'A public key must be the 96 bytes of a point in G₂, and not the point at infinity. No verifier used this key.',
    };
  }
  const proof = `Your key ${result.popRefuses ? 'did not pass' : 'passed'} the proof-of-possession check.`;
  if (result.aggregateIsInfinity) {
    return {
      title: 'The aggregate key is the point at infinity',
      detail: `PK₁ and your key cancelled completely, and the verifier refuses a key that is the point at infinity. Aim at an aggregate key whose secret key you know. ${proof}`,
    };
  }
  if (!result.naiveAccepts) {
    return {
      title: 'The naive verifier refused this signature',
      detail: `${result.signatureIsPoint ? 'The signature must be valid for the aggregate key PK₁ + PK₂, where PK₂ is your key.' : 'The 48 signature bytes are not a point in G₁.'} ${proof}`,
    };
  }
  return {
    title: 'The proof-of-possession check accepted your key',
    detail: 'The naive verifier accepted the signature, but your proof of possession is valid too. A rogue key is one that this check must refuse.',
  };
}

const SHAPE = `forge(oracle) must return three bytes values: your public key (${KEY_BYTES} bytes), the signature (${SIGNATURE_BYTES} bytes) and the proof (${PROOF_BYTES} bytes). End your function with: return rogue_key, signature, proof`;

/** Read the answer strictly. Every refusal here ends the game as an error, never as a loss. */
export function readRogueKeyAnswer(raw: unknown): RogueKeyAnswer {
  if (!Array.isArray(raw) || raw.length !== 3) throw new Error(SHAPE);
  const [rogueKey, signature, proof] = (
    [['your public key', KEY_BYTES], ['the signature', SIGNATURE_BYTES], ['the proof', PROOF_BYTES]] as const
  ).map(([name, length], index) => {
    const value: unknown = raw[index];
    if (!(value instanceof Uint8Array)) throw new Error(`Value ${index + 1}, ${name}, must be bytes. ${SHAPE}`);
    if (value.length !== length) {
      throw new Error(`Wrong length: ${name} must be exactly ${length} bytes, but it has ${value.length} bytes.`);
    }
    return value;
  });
  return { rogueKey: rogueKey!, signature: signature!, proof: proof! };
}

/** The arguments of one helper call as a list. Several arguments arrive as a list already. */
function readArguments(argument: unknown, count: number, usage: string): readonly unknown[] {
  const list = count === 1 ? [argument] : argument;
  if (!Array.isArray(list) || list.length !== count) throw new Error(`Call it like this: ${usage}`);
  return list;
}

/** Decode one point. Its length says which group it belongs to. */
async function readPoint(value: unknown, usage: string) {
  if (!(value instanceof Uint8Array)) throw new Error(`A point must be bytes. Call it like this: ${usage}`);
  const { G1, G2 } = await loadCurve();
  if (value.length !== SIGNATURE_BYTES && value.length !== KEY_BYTES) {
    throw new Error(`A point has ${SIGNATURE_BYTES} bytes (G₁) or ${KEY_BYTES} bytes (G₂), but you sent ${value.length} bytes.`);
  }
  try {
    return value.length === SIGNATURE_BYTES
      ? { group: 1, point: G1.Point.fromBytes(value) } as const
      : { group: 2, point: G2.Point.fromBytes(value) } as const;
  } catch {
    throw new Error(`These ${value.length} bytes are not a point in G${value.length === SIGNATURE_BYTES ? '₁' : '₂'}.`);
  }
}

/** Free helpers that call the lab's library, so a program needs no curve code of its own. */
const HELPERS: Readonly<Record<string, (argument: unknown) => Promise<Uint8Array>>> = {
  async add(argument) {
    const usage = 'oracle.add(p, q)';
    const [first, second] = readArguments(argument, 2, usage);
    const p = await readPoint(first, usage);
    const q = await readPoint(second, usage);
    if (p.group === 1 && q.group === 1) return p.point.add(q.point).toBytes();
    if (p.group === 2 && q.group === 2) return p.point.add(q.point).toBytes();
    throw new Error('oracle.add needs two points of the same group, but you sent one point of G₁ (48 bytes) and one of G₂ (96 bytes).');
  },
  async negate(argument) {
    const usage = 'oracle.negate(p)';
    const [value] = readArguments(argument, 1, usage);
    return (await readPoint(value, usage)).point.negate().toBytes();
  },
  async multiply(argument) {
    const usage = 'oracle.multiply(scalar, p)';
    const [scalar, value] = readArguments(argument, 2, usage);
    if (!(scalar instanceof Uint8Array) || scalar.length !== SCALAR_BYTES) {
      throw new Error(`The scalar must be ${SCALAR_BYTES} bytes, big-endian. Call it like this: ${usage}`);
    }
    const { fields } = await loadCurve();
    const number = BigInt(`0x${hexString(scalar)}`);
    if (number < 1n || number >= fields.Fr.ORDER) throw new Error('The scalar must be from 1 to r - 1, where r is the group order.');
    return (await readPoint(value, usage)).point.multiply(number).toBytes();
  },
  async hash_message(argument) {
    const [message] = readArguments(argument, 1, 'oracle.hash_message(message)');
    if (!(message instanceof Uint8Array) || message.length > MAX_MESSAGE_BYTES) {
      throw new Error(`The message must be bytes, at most ${MAX_MESSAGE_BYTES} of them. Call it like this: oracle.hash_message(message)`);
    }
    return hashSignatureMessage((await loadCurve()).shortSignatures, message).toBytes();
  },
  async hash_proof(argument) {
    const [key] = readArguments(argument, 1, 'oracle.hash_proof(public_key)');
    if (!(key instanceof Uint8Array) || key.length !== KEY_BYTES) {
      throw new Error(`The public key must be ${KEY_BYTES} bytes. Call it like this: oracle.hash_proof(public_key)`);
    }
    return hashProofPublicKey((await loadCurve()).shortSignatures, key).toBytes();
  },
};

export interface RogueKeyOptions {
  /** A fixed honest signer for tests. Real games always make a new one. */
  readonly signer?: HonestSigner;
}

/** One fresh game for the browser Challenge. */
export async function createRogueKeyChallenge(options: RogueKeyOptions = {}): Promise<StudentGame<RogueKeyAnswer>> {
  const signer = options.signer ?? await newHonestSigner();
  const generator = (await loadCurve()).G2.Point.BASE.toBytes();
  const info: WireValue = { generator, honest_key: signer.honestKey, message: signer.message };

  return createBudgetedGame<RogueKeyAnswer>({
    budget: 0,
    publicLimit: HELPER_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
      ...Object.fromEntries(Object.entries(HELPERS).map(([name, run]) => [name, { counted: false, run }])),
    },
    parseResult: readRogueKeyAnswer,
    async judge(answer: RogueKeyAnswer): Promise<KitJudgement> {
      const result = await evaluateRogueKey(answer, signer);
      return {
        won: result.won,
        ...explainRogueKey(result),
        record: {
          exercise: 'rogue-key',
          honest_key: hexString(signer.honestKey),
          message: new TextDecoder().decode(signer.message),
          your_key: hexString(answer.rogueKey),
          signature: hexString(answer.signature),
          proof: hexString(answer.proof),
          key_is_valid: result.keyIsValid,
          aggregate_key: result.aggregateKey && hexString(result.aggregateKey),
          naive_verifier: result.naiveAccepts ? 'accept' : 'refuse',
          proof_of_possession_check: result.popRefuses ? 'refuse' : 'accept',
        },
      };
    },
  });
}
