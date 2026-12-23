import type { Jwk, PublicKeyEntry } from "./types.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function encodeText(value: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(value) as Uint8Array<ArrayBuffer>;
}

export function decodeText(value: Uint8Array): string {
  return decoder.decode(value);
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 8192) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(value: string): Uint8Array<ArrayBuffer> {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

export function randomId(): string {
  return bytesToBase64Url(randomBytes(18));
}

export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map((entry) => stableStringify(entry)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const entries = Object.keys(record)
    .sort()
    .filter((key) => record[key] !== undefined)
    .map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`);
  return `{${entries.join(",")}}`;
}

export async function generateSigningKeys(): Promise<{ privateJwk: Jwk; publicJwk: Jwk }> {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { privateJwk, publicJwk };
}

export function publicJwkFromPrivate(privateJwk: Jwk): Jwk {
  return {
    kty: privateJwk.kty,
    crv: privateJwk.crv,
    x: privateJwk.x,
    y: privateJwk.y,
    kid: privateJwk.kid,
    alg: privateJwk.alg,
    ext: true,
    key_ops: ["verify"]
  };
}

export async function importPrivateKey(jwk: Jwk): Promise<CryptoKey> {
  return crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
}

export async function importPublicKey(jwk: Jwk): Promise<CryptoKey> {
  return crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
}

export async function deriveChunkKey(sessionSecret: string, sessionId: string, productId: string, chunkIndex: number): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.importKey("raw", base64UrlToBytes(sessionSecret), "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({
    name: "HKDF",
    hash: "SHA-256",
    salt: encodeText(sessionId),
    info: encodeText(`fivem-payload:${productId}:${chunkIndex}`)
  }, keyMaterial, 256);
  return crypto.subtle.importKey("raw", bits, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export async function encryptChunk(plaintext: Uint8Array<ArrayBuffer>, key: CryptoKey, additionalData: string): Promise<{ iv: string; data: string }> {
  const iv = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: encodeText(additionalData) }, key, plaintext);
  return { iv: bytesToBase64Url(iv), data: bytesToBase64Url(new Uint8Array(ciphertext)) };
}

export async function decryptChunk(chunk: { iv: string; data: string }, key: CryptoKey, additionalData: string): Promise<Uint8Array<ArrayBuffer>> {
  const plaintext = await crypto.subtle.decrypt({
    name: "AES-GCM",
    iv: base64UrlToBytes(chunk.iv),
    additionalData: encodeText(additionalData)
  }, key, base64UrlToBytes(chunk.data));
  return new Uint8Array(plaintext);
}

export function concatBytes(chunks: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const length = chunks.reduce((total, chunk) => total + chunk.length, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.length;
  }
  return result;
}

export function timingSafeEqual(left: string, right: string): boolean {
  const leftBytes = encodeText(left);
  const rightBytes = encodeText(right);
  let difference = leftBytes.length ^ rightBytes.length;
  const length = Math.max(leftBytes.length, rightBytes.length);
  for (let index = 0; index < length; index += 1) {
    difference |= (leftBytes[index] ?? 0) ^ (rightBytes[index] ?? 0);
  }
  return difference === 0;
}

export function isPublicKeyEntry(value: unknown): value is PublicKeyEntry {
  if (typeof value !== "object" || value === null) return false;
  const entry = value as Partial<PublicKeyEntry>;
  return typeof entry.kid === "string" && typeof entry.jwk === "object" && entry.jwk !== null;
}
