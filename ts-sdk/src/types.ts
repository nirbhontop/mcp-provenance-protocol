/**
 * MPP TypeScript SDK — Core types.
 * Independent implementation of the MPP protocol types.
 */

export type HashAlg = 'blake3' | 'sha256';
export type SigAlg = 'EdDSA' | 'ML-DSA-65' | 'SLH-DSA';
export type Relation = 'wasDerivedFrom' | 'used' | 'inputTo';

export interface Digest {
  alg: HashAlg;
  hex: string;
}

export interface ContentRef {
  digest: Digest;
  text_digest?: Digest;
  canon: string;
}

export interface ObjectRef {
  content: ContentRef;
  media_type: string;
  size: number;
}

export interface SourceInfo {
  origin_id: string;
  source_version: string;
  observed_at: string;
}

export interface ParentEdge {
  pid: string;
  content_digest: Digest;
  relation: Relation;
  field?: string;
  parent_field?: string;
}

export interface Transform {
  descriptor: string;
  actor: string;
  performed_at: string;
  parents: ParentEdge[];
}

export interface Sig {
  alg: SigAlg;
  kid: string;
  jws: string;
}

export interface Anchor {
  scitt?: string;
}

export interface Envelope {
  mpp: string;
  pid: string;
  object: ObjectRef;
  source?: SourceInfo;
  transform?: Transform;
  trace_id?: string;
  sig?: Sig;
  anchor?: Anchor;
}

export const PROTOCOL_VERSION = '0.1';
export const META_KEY = 'dev.mpp.v0/provenance';

export enum TrustTier {
  T0Untrusted = 0,
  T1Known = 1,
  T2Anchored = 2,
}

export type AxisState =
  | { state: 'pass' }
  | { state: 'fail'; reason: string }
  | { state: 'degraded'; reason: string }
  | { state: 'not_applicable' };

export interface Verdict {
  integrity: AxisState;
  authenticity: AxisState;
  trust: AxisState;
  freshness: AxisState;
  completeness: AxisState;
  consistency: AxisState;
  tier: TrustTier;
}
