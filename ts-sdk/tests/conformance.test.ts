/**
 * Cross-language conformance tests.
 * These verify that the TypeScript SDK produces identical results to the Rust implementation
 * for the committed conformance vector.
 */

import { readFileSync } from 'fs';
import { join } from 'path';
import {
  SigningKey,
  contentDigest,
  createOriginEnvelope,
  signEnvelope,
  envelopeFromJson,
  verifyAuthenticity,
  verifyIntegrity,
  computeDigest,
  jcsSerialize,
  formatDigest,
} from '../src/index.js';
import { signedBytes } from '../src/envelope.js';

// The committed conformance vector (same as Rust's vectors/origin_v0_1.json).
const VECTOR_PATH = join(process.cwd(), 'vectors', 'origin_v0_1.json');
const VECTOR_JSON = readFileSync(VECTOR_PATH, 'utf-8');

// Fixed seed used in Rust: [0u8; 32]
const SEED = new Uint8Array(32); // all zeros

const CONTENT = {
  issue: 42,
  title: 'Widget overheats',
  labels: ['bug', 'hardware'],
  state: 'open',
};

const SOURCE = {
  origin_id: 'github.com/acme/widgets#issue/42',
  source_version: 'etag:"abc123"',
  observed_at: '2026-12-13T10:00:00Z',
};

describe('Cross-language conformance', () => {
  test('content digest matches Rust output', () => {
    const digest = contentDigest(CONTENT, 'blake3');
    // This hex must match the Rust-generated vector's object.content.digest.
    expect(digest.hex).toBe(
      '7cfcdedbd2a128d6f38f69008325b51654c43ebd21de88b0a3df06834b5522d7'
    );
  });

  test('JCS canonicalization matches Rust', () => {
    // The JCS of the content must be identical across implementations.
    const canon = jcsSerialize(CONTENT);
    // JCS sorts keys: issue, labels, state, title.
    expect(canon).toBe(
      '{"issue":42,"labels":["bug","hardware"],"state":"open","title":"Widget overheats"}'
    );
  });

  test('key thumbprint matches Rust output', () => {
    const sk = SigningKey.fromSeed(SEED);
    expect(sk.kid()).toBe('9ZP03Nu8GrXPAUkbKNxHOKBzxPX83SShgFkRNK-f2lw');
  });

  test('origin envelope matches committed vector', () => {
    const sk = SigningKey.fromSeed(SEED);
    let env = createOriginEnvelope(CONTENT, 'application/json', SOURCE, 'blake3');
    env = signEnvelope(env, sk);

    // Parse the committed vector.
    const committed = JSON.parse(VECTOR_JSON);

    // PIDs must match.
    expect(env.pid).toBe(committed.pid);
    // Content digest must match.
    expect(formatDigest(env.object.content.digest)).toBe(committed.object.content.digest);
    // kid must match.
    expect(env.sig!.kid).toBe(committed.sig.kid);
    // Size must match.
    expect(env.object.size).toBe(committed.object.size);
  });

  test('signed bytes hash matches Rust pinned value', () => {
    const sk = SigningKey.fromSeed(SEED);
    let env = createOriginEnvelope(CONTENT, 'application/json', SOURCE, 'blake3');
    env = signEnvelope(env, sk);

    // Compute signed-view bytes and hash them with BLAKE3.
    const bytes = signedBytes(env);
    const hash = computeDigest('blake3', bytes);

    // This must match the Rust test `signed_bytes_are_pinned`.
    expect(hash.hex).toBe(
      '0f41134c4387da360d1e2ebdffcc69f039cb906bb99101252b44af2dd61bce21'
    );
  });

  test('signature from Rust vector verifies in TypeScript', () => {
    const sk = SigningKey.fromSeed(SEED);
    const vk = sk.verifyingKey();

    // Parse the committed vector (Rust-generated).
    const committed = envelopeFromJson(VECTOR_JSON);

    // Verify the Rust-generated signature using TypeScript verification.
    const auth = verifyAuthenticity(committed, vk);
    expect(auth.state).toBe('pass');
  });

  test('TypeScript-generated signature verifies against committed content', () => {
    const sk = SigningKey.fromSeed(SEED);
    const vk = sk.verifyingKey();

    let env = createOriginEnvelope(CONTENT, 'application/json', SOURCE, 'blake3');
    env = signEnvelope(env, sk);

    const auth = verifyAuthenticity(env, vk);
    expect(auth.state).toBe('pass');

    const integ = verifyIntegrity(env, CONTENT);
    expect(integ.state).toBe('pass');
  });

  test('reserialized content still verifies integrity', () => {
    const sk = SigningKey.fromSeed(SEED);
    let env = createOriginEnvelope(CONTENT, 'application/json', SOURCE, 'blake3');
    env = signEnvelope(env, sk);

    // Same data, different key order.
    const reordered = {
      state: 'open',
      labels: ['bug', 'hardware'],
      title: 'Widget overheats',
      issue: 42,
    };
    const integ = verifyIntegrity(env, reordered);
    expect(integ.state).toBe('pass');
  });

  test('tampered content fails integrity', () => {
    const sk = SigningKey.fromSeed(SEED);
    let env = createOriginEnvelope(CONTENT, 'application/json', SOURCE, 'blake3');
    env = signEnvelope(env, sk);

    const altered = { ...CONTENT, state: 'closed' };
    const integ = verifyIntegrity(env, altered);
    expect(integ.state).toBe('fail');
  });

  test('wrong key fails authenticity', () => {
    const sk = SigningKey.fromSeed(SEED);
    const otherSk = SigningKey.fromSeed(new Uint8Array(32).fill(1));
    const otherVk = otherSk.verifyingKey();

    let env = createOriginEnvelope(CONTENT, 'application/json', SOURCE, 'blake3');
    env = signEnvelope(env, sk);

    const auth = verifyAuthenticity(env, otherVk);
    expect(auth.state).toBe('fail');
  });

  test('BLAKE3 empty input matches known vector', () => {
    const d = computeDigest('blake3', new Uint8Array(0));
    expect(d.hex).toBe(
      'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'
    );
  });

  test('SHA-256 empty input matches known vector', () => {
    const d = computeDigest('sha256', new Uint8Array(0));
    expect(d.hex).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    );
  });
});
