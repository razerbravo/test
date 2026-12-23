import { describe, expect, test } from "bun:test";
import { bytesToBase64Url, generateSigningKeys, randomBytes } from "../src/crypto.ts";
import { decryptProductPayload, encryptProductPayload } from "../src/payload.ts";
import { signToken, verifyToken } from "../src/tokens.ts";
import type { Product, PublicKeyEntry } from "../src/types.ts";

const keys = await generateSigningKeys();
const privateJwk = { ...keys.privateJwk, kid: "test-key" };
const publicJwk = { ...keys.publicJwk, kid: "test-key" };
const publicKeys: PublicKeyEntry[] = [{ kid: "test-key", jwk: publicJwk }];

describe("signed tokens", () => {
  test("verifies a valid token and rejects tampering", async () => {
    const token = await signToken(privateJwk, "test-key", { value: "original", nested: { b: 2, a: 1 } });
    expect(await verifyToken(token, publicKeys)).toEqual({ value: "original", nested: { b: 2, a: 1 } });
    const tampered = { ...token, payload: { ...token.payload, value: "tampered" } };
    await expect(verifyToken(tampered, publicKeys)).rejects.toThrow("invalid_signature");
  });
});

describe("payload encryption", () => {
  test("round-trips chunked UTF-8 payloads and rejects a wrong session secret", async () => {
    const product: Product = {
      id: "prod_test",
      name: "Test",
      serverPayload: "server π code ".repeat(40),
      clientPayload: "client π code",
      chunkSize: 64,
      createdAt: new Date().toISOString()
    };
    const sessionSecret = bytesToBase64Url(randomBytes(32));
    const payloadPackage = await encryptProductPayload(product, sessionSecret, "ses_test", privateJwk, "test-key");
    expect(payloadPackage.payload.chunkCount).toBeGreaterThan(1);
    expect(await decryptProductPayload(payloadPackage, sessionSecret, publicKeys)).toBe(product.serverPayload);
    const wrongSecret = bytesToBase64Url(randomBytes(32));
    await expect(decryptProductPayload(payloadPackage, wrongSecret, publicKeys)).rejects.toThrow();
  });
});
