/**
 * MPP TypeScript SDK — Envelope construction, signing, verification.
 */

import type { Envelope, SourceInfo, Transform, ParentEdge, HashAlg, Digest, AxisState } from './types.js';
import { PROTOCOL_VERSION, TrustTier } from './types.js';
import { contentDigest, formatDigest, parseDigest, computeDigest, verifyDigest } from './crypto.js';
import { jcsBytes, jcsSerialize } from './canon.js';
import { SigningKey, VerifyingKey } from './crypto.js';
import type { Verdict } from './types.js';

function pass(): AxisState { return { state: 'pass' }; }
function fail(reason: string): AxisState { return { state: 'fail', reason }; }
function degraded(reason: string): AxisState { return { state: 'degraded', reason }; }
function na(): AxisState { return { state: 'not_applicable' }; }

/**
 * Build an unsigned origin envelope.
 */
export function createOriginEnvelope(
  structured: unknown,
  mediaType: string,
  source: SourceInfo,
  alg: HashAlg = 'blake3',
): Envelope {
  const digest = contentDigest(structured, alg);
  const canonBytes = jcsBytes(structured);
  return {
    mpp: PROTOCOL_VERSION,
    pid: `mpp:obj:${digest.hex}`,
    object: {
      content: {
        digest,
        canon: 'jcs',
      },
      media_type: mediaType,
      size: canonBytes.length,
    },
    source,
  };
}

/**
 * Build an unsigned derived envelope.
 */
export function createDerivedEnvelope(
  structured: unknown,
  mediaType: string,
  transform: Transform,
  alg: HashAlg = 'blake3',
): Envelope {
  const digest = contentDigest(structured, alg);
  const canonBytes = jcsBytes(structured);
  return {
    mpp: PROTOCOL_VERSION,
    pid: `mpp:obj:${digest.hex}`,
    object: {
      content: {
        digest,
        canon: 'jcs',
      },
      media_type: mediaType,
      size: canonBytes.length,
    },
    transform,
  };
}

/**
 * Compute the signed view bytes (JCS of envelope minus sig and anchor).
 */
export function signedBytes(env: Envelope): Uint8Array {
  const clone: Record<string, unknown> = { ...env };
  delete clone.sig;
  delete clone.anchor;
  // Serialize digest fields to their string form for JCS.
  const serializable = toSerializable(clone);
  return jcsBytes(serializable);
}

/**
 * Sign an envelope in place.
 */
export function signEnvelope(env: Envelope, sk: SigningKey): Envelope {
  const bytes = signedBytes(env);
  const jws = sk.signDetached(bytes);
  return {
    ...env,
    sig: {
      alg: 'EdDSA',
      kid: sk.kid(),
      jws,
    },
  };
}

/**
 * Verify an envelope's authenticity (signature).
 */
export function verifyAuthenticity(env: Envelope, vk: VerifyingKey): AxisState {
  if (!env.sig) return fail('envelope is unsigned');
  if (env.sig.alg !== 'EdDSA') return fail(`unsupported sig alg: ${env.sig.alg}`);
  const bytes = signedBytes(env);
  if (vk.verifyDetached(env.sig.jws, bytes)) {
    return pass();
  }
  return fail('signature invalid');
}

/**
 * Verify an envelope's integrity (content digest matches structured content).
 */
export function verifyIntegrity(env: Envelope, structured: unknown): AxisState {
  const got = contentDigest(structured, env.object.content.digest.alg);
  if (got.hex === env.object.content.digest.hex) {
    return pass();
  }
  return fail('content does not match declared digest');
}

/**
 * Build an object-level verdict (integrity + authenticity only; trust/completeness/consistency
 * are NotApplicable at this level, same as the Rust implementation).
 */
export function objectVerdict(env: Envelope, vk: VerifyingKey, structured: unknown): Verdict {
  return {
    integrity: verifyIntegrity(env, structured),
    authenticity: verifyAuthenticity(env, vk),
    trust: na(),
    freshness: env.source && env.source.source_version ? pass() : na(),
    completeness: na(),
    consistency: na(),
    tier: TrustTier.T0Untrusted,
  };
}

// --- Serialization helpers ---

/**
 * Convert an Envelope to a JSON-serializable object where Digest fields
 * are represented as "alg:hex" strings (matching the Rust serde format).
 */
function toSerializable(obj: unknown): unknown {
  if (obj === null || obj === undefined) return obj;
  if (typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(toSerializable);

  const o = obj as Record<string, unknown>;

  // Detect Digest objects: { alg, hex }.
  if ('alg' in o && 'hex' in o && typeof o.alg === 'string' && typeof o.hex === 'string' &&
      Object.keys(o).length === 2) {
    return formatDigest(o as unknown as Digest);
  }

  const result: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(o)) {
    if (v === undefined) continue;
    result[k] = toSerializable(v);
  }
  return result;
}

/**
 * Serialize an envelope to JSON (matching the Rust output format).
 */
export function envelopeToJson(env: Envelope): string {
  return JSON.stringify(toSerializable(env));
}

/**
 * Parse an envelope from JSON.
 */
export function envelopeFromJson(json: string, maxBytes: number = 256 * 1024): Envelope {
  if (json.length > maxBytes) {
    throw new Error(`envelope too large: ${json.length} > ${maxBytes}`);
  }
  const raw = JSON.parse(json);
  if (raw.mpp !== PROTOCOL_VERSION) {
    throw new Error(`unsupported mpp version: ${raw.mpp}`);
  }
  // Parse digest strings back into Digest objects.
  return fromSerializable(raw) as Envelope;
}

function fromSerializable(obj: unknown): unknown {
  if (obj === null || obj === undefined) return obj;
  if (typeof obj === 'string') {
    // Try parsing as digest "alg:hex".
    if (/^(blake3|sha256):[0-9a-f]+$/.test(obj)) {
      return parseDigest(obj);
    }
    return obj;
  }
  if (typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(fromSerializable);

  const o = obj as Record<string, unknown>;
  const result: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(o)) {
    // Known fields that contain digest strings.
    if ((k === 'digest' || k === 'text_digest' || k === 'content_digest') && typeof v === 'string') {
      result[k] = parseDigest(v);
    } else {
      result[k] = fromSerializable(v);
    }
  }
  return result;
}
