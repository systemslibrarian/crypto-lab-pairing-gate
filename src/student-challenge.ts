import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import rogueKeySolution from '../python/solutions/rogue_key.py?raw';
import rogueKeyStarter from '../python/starters/rogue_key.py?raw';
import {
  HELPER_LIMIT,
  KEY_BYTES,
  PROOF_BYTES,
  SCALAR_BYTES,
  SIGNATURE_BYTES,
  createRogueKeyChallenge,
  type RogueKeyAnswer,
} from './challenge/rogue-key';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return [new Uint8Array(96), new Uint8Array(48), new Uint8Array(48)]; }';

const FORGERY_SUCCESS = 'Forgery success is the share of fresh games you won. A game counts as won when this lab’s naive verifier accepts your signature for the honest key and yours together, and the proof-of-possession check refuses your key. The result is about a verifier that adds public keys without any proof. It says nothing against BLS software that checks a proof of possession for every key.';

const API_HINT = `def forge(oracle) -> tuple[bytes, bytes, bytes]. Points are bytes: ${SIGNATURE_BYTES} for G₁ and ${KEY_BYTES} for G₂. oracle.info() returns a dictionary with "generator" and "honest_key" (${KEY_BYTES} bytes each) and "message" (bytes). oracle.add(p, q), oracle.negate(p) and oracle.multiply(scalar, p) return a point of the same group; a scalar is ${SCALAR_BYTES} bytes, big-endian. oracle.hash_message(message) and oracle.hash_proof(public_key) return points in G₁. End with return rogue_key, signature, proof.`;

/** The shared quick reference says that forge returns m, t. Here it returns three values. */
const QUICK_REFERENCE = `Return shape in this lab: <code>forge</code> returns your public key (${KEY_BYTES} bytes), your signature (${SIGNATURE_BYTES} bytes) and your proof of possession (${PROOF_BYTES} bytes) as three bytes values: <code>return rogue_key, signature, proof</code>.`;

const READING = [
  {
    href: 'https://doi.org/10.1007/3-540-39200-9_26',
    label: 'Boneh, Gentry, Lynn and Shacham (2003), Aggregate and Verifiably Encrypted Signatures from Bilinear Maps',
  },
  {
    href: 'https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/',
    label: 'CFRG BLS draft, section 3.3: the proof of possession and the fast signature check that needs it',
  },
];

export const rogueKey: StudentExercise<RogueKeyAnswer> = {
  id: 'pairing-rogue-key',
  label: 'Publish a rogue key and sign alone for two signers',
  description:
    'An honest signer has published the public key PK₁ and signs nothing. You publish the second key, last. The naive verifier adds both keys and checks one signature with the sum.',
  inputHint:
    `Return three bytes values: your public key (${KEY_BYTES} bytes, a point in G₂), a signature on the message (${SIGNATURE_BYTES} bytes, a point in G₁) and a proof of possession for your key (${PROOF_BYTES} bytes, a point in G₁). The starter’s sign() and prove() make the last two.`,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: FORGERY_SUCCESS },
  card: {
    construction:
      'Real BLS signatures on the curve BLS12-381, checked by the same library calls as Section D. A public key is a point in the group G₂, and a signature is a point in the group G₁. A secret key is a number sk. Its public key is the generator (a fixed point of G₂) multiplied by sk, written sk · G₂ as in Section D. Its signature on a message m is sk · H(m), where H(m) is the message hashed to a point in G₁. The naive aggregate key is the sum PK₁ + PK₂.',
    game:
      'You receive the generator, PK₁ and a message. You return your own key PK₂, one signature on the message and a proof of possession for PK₂. The oracle, the object that your program receives, also adds, negates and multiplies points and hashes to the curve for you. So you write no curve arithmetic.',
    budget: `Every helper is free. One game allows ${HELPER_LIMIT} helper calls in total, oracle.info() included. You get one answer per game.`,
    predict:
      'Before you run anything, decide how often a signer who publishes last can sign alone for both signers: never, sometimes or always. Then decide whether the same signer can make a valid proof of possession for the key they published.',
    notes: [
      'A proof of possession is a signature on the public key itself, made with the secret key of that public key. Every hash here also takes in a fixed label, called a tag. Proofs and messages have different tags, so a signature on a message cannot be used as a proof.',
      'The proof-of-possession check refuses every wrong proof, even for an ordinary key. So the refusal alone does not show that the defence works. Ask yourself why you cannot make a valid proof for the key you publish.',
    ],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: rogueKeyStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: rogueKeySolution,
    title: 'Subtract the honest key, then sign alone',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'The program picks a secret t (Section D calls it sk₂) and publishes PK₂ = t · G₂ − PK₁. The naive verifier adds PK₁, so the honest key cancels and the aggregate key is exactly t · G₂. The program knows t, so the ordinary signature t · H(m) is valid for the aggregate key. PK₂ is an ordinary point in the right group, so no check of its format can catch it. The secret key of PK₂ is t − sk₁, and nobody but the honest signer knows sk₁. That is why the proof of possession fails: it must be made with the secret key of PK₂. A verifier with this defence checks one proof for each key before it adds the keys, so it never adds PK₂. The fast check in the CFRG BLS draft (section 3.3.4) adds the keys too, but it requires a valid proof for every key first.',
  },
  createGame: () => createRogueKeyChallenge(),
};

export function mountPairingGateChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [rogueKey],
    kind: 'Forge',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Publish your public key last, then sign alone for a set that includes an honest signer.',
    intro:
      'Section D runs this attack for you. Here you write it yourself in Python and measure how often it works. An honest signer publishes a public key first, you publish yours last, and the naive verifier adds the two keys and checks one signature with the sum. A second check asks for a proof of possession, a signature that shows you know the secret key of your public key, and your key must fail this check.',
    rules:
      'Every game makes a new honest signer and a new message. The honest signer signs nothing. You win a game when your key is a point in G₂ and not the point at infinity (the zero of the group), the naive verifier accepts your signature with the aggregate key PK₁ + PK₂, and the proof-of-possession check refuses your key. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new honest signer and a new message. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows every helper call of your program with its result, and the verdict on your answer. After a loss, the verdict names the first rule that failed. When your key is a valid key, it also says whether the key passed the proof-of-possession check. Each game wipes the honest signer’s secret key as soon as PK₁ exists, so your program can never see it.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you think a signer who publishes last can sign alone for both signers, and whether that signer can prove possession of the published key.',
        'Run the starter without changing it. It publishes an ordinary key. Explain why its key passes the proof-of-possession check while the naive verifier refuses its signature.',
        'Write the attack and compare your measured success with your prediction.',
        'Write the secret key of your rogue key as a formula. Name the part of it that you do not know, and explain why the proof of possession fails.',
        'A verifier checks one proof for every key before it adds the keys. Explain why it does not need a new proof for every message.',
      ],
      handIn: 'Hand in your program, the exported results and your formula from step 4 with one sentence that explains it.',
      link: {
        href: 'https://systemslibrarian.github.io/crypto-lab-musig-gate/#challenge',
        label: 'MuSig Gate has the same idea for Schnorr signatures: compare its Challenge with this one',
      },
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'pairing-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'pairing-gate-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        if ((item.textContent ?? '').startsWith('Return shapes:')) item.innerHTML = QUICK_REFERENCE;
      }
    },
  });
}
