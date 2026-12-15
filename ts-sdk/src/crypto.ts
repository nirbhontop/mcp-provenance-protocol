/**
 * MPP TypeScript SDK — Cryptographic primitives.
 * Uses @noble/ed25519 and @noble/hashes (audited, no-dependency libraries).
 */

import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { blake3 } from '@noble/hashes/blake3';
import { sha256 } from '@noble/hashes/sha256';

// @noble/ed25519 v2 requires sha512 to be configured.
ed.etc.sha512Sync = (...m: Uint8Array[]) => {
  const h = sha512.create();
  for (const msg of m) h.update(msg);
  return h.digest();
};
import type { Digest, HashAlg } from './types.js';
import { jcsBytes } from './canon.js';

// ed25519 v2 uses synchronous API — no need for async.

/**
 * Compute a content digest.
 */
export function computeDigest(alg: HashAlg, bytes: Uint8Array): Digest {
  const raw = alg === 'blake3' ? blake3(bytes) : sha256(bytes);
  return { alg, hex: bytesToHex(raw) };
}

/**
 * Compute content digest of structured JSON (JCS canonicalization then hash).
 */
export function contentDigest(value: unknown, alg: HashAlg = 'blake3'): Digest {
  return computeDigest(alg, jcsBytes(value));
}

/**
 * Verify a digest against bytes.
 */
export function verifyDigest(expected: Digest, bytes: Uint8Array): boolean {
  const got = computeDigest(expected.alg, bytes);
  return got.hex === expected.hex;
}

/**
 * Parse a digest string "alg:hex".
 */
export function parseDigest(s: string): Digest {
  const idx = s.indexOf(':');
  if (idx < 0) throw new Error(`malformed digest: ${s}`);
  const alg = s.slice(0, idx) as HashAlg;
  if (alg !== 'blake3' && alg !== 'sha256') throw new Error(`unknown hash alg: ${alg}`);
  return { alg, hex: s.slice(idx + 1) };
}

/**
 * Format a digest to "alg:hex".
 */
export function formatDigest(d: Digest): string {
  return `${d.alg}:${d.hex}`;
}

// --- Ed25519 ---

export class SigningKey {
  private privKey: Uint8Array;
  public pubKey: Uint8Array;

  constructor(seed: Uint8Array) {
    this.privKey = seed;
    this.pubKey = ed.getPublicKey(seed);
  }

  static fromSeed(seed: Uint8Array): SigningKey {
    return new SigningKey(seed);
  }

  kid(): string {
    return ed25519Thumbprint(this.pubKey);
  }

  signerId(): string {
    return `mpp:agent:${this.kid()}`;
  }

  verifyingKey(): VerifyingKey {
    return new VerifyingKey(this.pubKey);
  }

  /**
   * Produce a compact detached JWS over payload_bytes.
   * Format: BASE64URL(header)..BASE64URL(signature)
   */
  signDetached(payloadBytes: Uint8Array): string {
    const header = protectedHeader(this.kid());
    const headerB64 = base64urlEncode(new TextEncoder().encode(header));
    const payloadB64 = base64urlEncode(payloadBytes);
    const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
    const sig = ed.sign(signingInput, this.privKey);
    const sigB64 = base64urlEncode(sig);
    return `${headerB64}..${sigB64}`;
  }
}

export class VerifyingKey {
  constructor(public pubKey: Uint8Array) {}

  kid(): string {
    return ed25519Thumbprint(this.pubKey);
  }

  signerId(): string {
    return `mpp:agent:${this.kid()}`;
  }

  /**
   * Verify a compact detached JWS against payload_bytes.
   */
  verifyDetached(jws: string, payloadBytes: Uint8Array): boolean {
    const parts = jws.split('.');
    if (parts.length !== 3 || parts[1] !== '') return false;
    const headerB64 = parts[0];
    const sigB64 = parts[2];

    // Decode and validate header.
    const headerJson = new TextDecoder().decode(base64urlDecode(headerB64));
    const header = JSON.parse(headerJson);
    if (header.alg !== 'EdDSA') return false;
    if (header.kid !== this.kid()) return false;

    const payloadB64 = base64urlEncode(payloadBytes);
    const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
    const sig = base64urlDecode(sigB64);

    return ed.verify(sig, signingInput, this.pubKey);
  }
}

// --- RFC 7638 JWK Thumbprint ---

function ed25519Thumbprint(pubkey: Uint8Array): string {
  const x = base64urlEncode(pubkey);
  const canonical = `{"crv":"Ed25519","kty":"OKP","x":"${x}"}`;
  const hash = sha256(new TextEncoder().encode(canonical));
  return base64urlEncode(hash);
}

function protectedHeader(kid: string): string {
  const kidEscaped = kid.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return `{"alg":"EdDSA","kid":"${kidEscaped}"}`;
}

// --- Base64URL ---

export function base64urlEncode(bytes: Uint8Array): string {
  // Use Buffer in Node.js for efficiency.
  const b64 = Buffer.from(bytes).toString('base64');
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64urlDecode(s: string): Uint8Array {
  const padded = s.replace(/-/g, '+').replace(/_/g, '/');
  return new Uint8Array(Buffer.from(padded, 'base64'));
}

// --- Hex ---

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}
