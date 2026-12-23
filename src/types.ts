export interface D1Result<T> {
  results: T[];
  success: boolean;
  meta?: unknown;
}

export interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  all<T>(): Promise<D1Result<T>>;
  run(): Promise<unknown>;
}

export interface D1Database {
  prepare(query: string): D1PreparedStatement;
}

export interface Env {
  ADMIN_PASSWORD?: string;
  LICENSE_PRIVATE_KEY_JWK?: string;
  LICENSE_PUBLIC_KEYS_JSON?: string;
  DB?: D1Database;
  STORE_PATH?: string;
  PORT?: string;
  CHUNK_SIZE?: string;
  SESSION_TTL_SECONDS?: string;
}

export interface Store {
  get<T>(key: string): Promise<T | null>;
  set<T>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<void>;
  list<T>(prefix: string): Promise<T[]>;
}

export interface Product {
  id: string;
  name: string;
  serverPayload: string;
  clientPayload: string;
  chunkSize: number;
  createdAt: string;
}

export interface ProductSummary {
  id: string;
  name: string;
  chunkSize: number;
  createdAt: string;
}

export interface LicenseRecord {
  id: string;
  productId: string;
  expiresAt: string;
  status: "active" | "revoked";
  instanceId: string | null;
  ipHint: string | null;
  createdAt: string;
  keyId: string;
}

export interface LicenseClaims {
  licenseId: string;
  productId: string;
  expiresAt: string;
  issuedAt: string;
  instanceId: string | null;
  ipHint: string | null;
}

export interface SignedToken<T> {
  payload: T;
  signature: string;
  kid: string;
}

export type LicenseToken = SignedToken<LicenseClaims>;

export interface SessionRecord {
  id: string;
  licenseId: string;
  productId: string;
  expiresAt: string;
  createdAt: string;
  lastSeenAt: string;
  status: "active" | "revoked";
  instanceId: string | null;
  ipHint: string | null;
}

export interface SessionClaims {
  sessionId: string;
  licenseId: string;
  productId: string;
  expiresAt: string;
  nonce: string;
}

export type SessionTicket = SignedToken<SessionClaims>;

export interface RiskEvent {
  id: string;
  licenseId: string | null;
  sessionId: string | null;
  type: string;
  createdAt: string;
  metadata: Record<string, unknown>;
}

export interface AdminSession {
  id: string;
  expiresAt: string;
  createdAt: string;
}

export interface PayloadChunk {
  index: number;
  iv: string;
  data: string;
}

export interface PayloadManifest {
  productId: string;
  sessionId: string;
  chunkCount: number;
  chunks: PayloadChunk[];
}

export type PayloadPackage = SignedToken<PayloadManifest>;

export interface ClientManifest {
  productId: string;
  payload: string;
}

export type ClientPackage = SignedToken<ClientManifest>;

export type Jwk = JsonWebKey & { kid?: string };

export interface PublicKeyEntry {
  kid: string;
  jwk: Jwk;
}
