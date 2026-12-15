/**
 * RFC 8785 (JCS) JSON Canonicalization.
 * Independent TypeScript implementation — does NOT call Rust.
 */

/**
 * Serialize a value to its JCS canonical form (RFC 8785).
 *
 * Rules:
 * - No whitespace between tokens.
 * - Object keys sorted by Unicode code point order.
 * - Numbers serialized per ECMAScript `Number.toString()`.
 * - Strings serialized per JSON with minimal escaping.
 * - null, true, false as literals.
 * - Arrays preserve order.
 * - Recursion on nested objects/arrays.
 */
export function jcsSerialize(value: unknown): string {
  if (value === null) return 'null';
  if (value === undefined) return 'null';

  const type = typeof value;

  if (type === 'boolean') return value ? 'true' : 'false';

  if (type === 'number') {
    const n = value as number;
    if (!Number.isFinite(n)) {
      throw new Error(`JCS: non-finite numbers not representable: ${n}`);
    }
    // Handle -0.
    if (Object.is(n, -0)) return '0';
    return JSON.stringify(n);
  }

  if (type === 'string') {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    const items = value.map((v) => jcsSerialize(v));
    return '[' + items.join(',') + ']';
  }

  if (type === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort((a, b) => {
      // Sort by Unicode code point (UTF-16 code unit comparison is correct for BMP).
      if (a < b) return -1;
      if (a > b) return 1;
      return 0;
    });
    const pairs = keys
      .filter((k) => obj[k] !== undefined) // skip undefined values
      .map((k) => JSON.stringify(k) + ':' + jcsSerialize(obj[k]));
    return '{' + pairs.join(',') + '}';
  }

  throw new Error(`JCS: unsupported type: ${type}`);
}

/**
 * Canonicalize a value to UTF-8 bytes.
 */
export function jcsBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(jcsSerialize(value));
}
