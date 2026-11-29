import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { fileURLToPath, URL } from 'node:url';

const read = (name: string): string =>
  readFileSync(fileURLToPath(new URL(`../${name}`, import.meta.url)), 'utf8');

test('BLS wording includes the draft verification and proof prerequisites', () => {
  const page = read('src/main.ts');
  const readme = read('README.md');

  assert.match(page, /Private key 1 ≤ sk &lt; r \(a nonzero scalar/);
  assert.match(page, /check its subgroup membership, and validate that the public key is a non-identity point/);
  assert.match(page, /final check for validated inputs, not the entire verification procedure/);
  assert.match(page, /valid <code>PopVerify<\/code> result for every participant/);
  assert.match(readme, /honest-key classroom example/);
  assert.doesNotMatch(page, /Verification is nothing more than/);
});

test('hash-to-curve wording separates determinism, random-oracle modeling, and discrete-log hardness', () => {
  const page = read('src/main.ts');

  assert.match(page, /SHA-256 deterministically turns a message into <em>pseudorandom-looking bytes<\/em>/);
  assert.match(page, /Under RFC 9380's construction and assumptions/);
  assert.match(page, /modeling guarantee is separate from the discrete-log hardness/);
  assert.doesNotMatch(page, /nobody knows its discrete log — so it behaves like a random oracle/);
});

test('deployment and P-256 sizes identify what is aggregated and how bytes are encoded', () => {
  const page = read('src/main.ts');
  const readme = read('README.md');

  assert.match(page, /BLSAggregate<\/code> covers the CIDs of its included BLS-signed messages/);
  assert.match(page, /block producer's own authentication is a separate signature/);
  assert.match(readme, /block producer's own header signature is separate/);
  assert.match(page, /64-byte x‖y payload; SEC 1 point encoding is 33 bytes compressed or 65 bytes uncompressed/);
  assert.match(page, /64-byte fixed-width r‖s in COSE ES256; other encodings differ/);
  assert.doesNotMatch(page, /A block containing 1,000 miner messages uses 1 aggregate signature/);
});
