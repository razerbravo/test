import { concatBytes, decodeText, deriveChunkKey, encodeText, encryptChunk, decryptChunk } from "./crypto.ts";
import { signToken, verifyToken } from "./tokens.ts";
import type { ClientPackage, Jwk, PayloadChunk, PayloadPackage, Product, PublicKeyEntry } from "./types.ts";

export async function encryptProductPayload(product: Product, sessionSecret: string, sessionId: string, privateJwk: Jwk, kid: string): Promise<PayloadPackage> {
  const bytes = encodeText(product.serverPayload);
  const chunkCount = Math.max(1, Math.ceil(bytes.length / product.chunkSize));
  const chunks: PayloadChunk[] = [];
  for (let index = 0; index < chunkCount; index += 1) {
    const start = index * product.chunkSize;
    const plaintext = bytes.subarray(start, start + product.chunkSize);
    const key = await deriveChunkKey(sessionSecret, sessionId, product.id, index);
    const additionalData = `${product.id}:${sessionId}:${index}`;
    const encrypted = await encryptChunk(plaintext, key, additionalData);
    chunks.push({ index, ...encrypted });
  }
  return signToken(privateJwk, kid, {
    productId: product.id,
    sessionId,
    chunkCount: chunks.length,
    chunks
  });
}

export async function decryptProductPayload(payloadPackage: PayloadPackage, sessionSecret: string, publicKeys: PublicKeyEntry[]): Promise<string> {
  const manifest = await verifyToken(payloadPackage, publicKeys);
  if (manifest.chunkCount !== manifest.chunks.length) throw new Error("invalid_chunk_count");
  const orderedChunks = [...manifest.chunks].sort((left, right) => left.index - right.index);
  const plaintextChunks: Uint8Array[] = [];
  for (let index = 0; index < orderedChunks.length; index += 1) {
    const chunk = orderedChunks[index];
    if (chunk.index !== index) throw new Error("invalid_chunk_order");
    const key = await deriveChunkKey(sessionSecret, manifest.sessionId, manifest.productId, chunk.index);
    const additionalData = `${manifest.productId}:${manifest.sessionId}:${chunk.index}`;
    plaintextChunks.push(await decryptChunk(chunk, key, additionalData));
  }
  return decodeText(concatBytes(plaintextChunks));
}

export async function createClientPackage(product: Product, privateJwk: Jwk, kid: string): Promise<ClientPackage> {
  return signToken(privateJwk, kid, {
    productId: product.id,
    payload: product.clientPayload
  });
}
