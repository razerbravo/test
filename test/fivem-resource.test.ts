import { expect, test } from "bun:test";
import { createRequire } from "node:module";
import { runInNewContext } from "node:vm";
import { bytesToBase64Url, generateSigningKeys, randomBytes } from "../src/crypto.ts";
import { encryptProductPayload } from "../src/payload.ts";
import { signToken } from "../src/tokens.ts";
import type { PayloadPackage, Product, PublicKeyEntry, SignedToken } from "../src/types.ts";

interface FiveMStub {
  verifyToken<T>(token: SignedToken<T>, publicKeys: PublicKeyEntry[]): T;
  decryptPayload(payloadPackage: PayloadPackage, sessionSecret: string, publicKeys: PublicKeyEntry[]): string;
}

const require = createRequire(import.meta.url);
const stub = require("../fivem-resource/server/index.js") as FiveMStub;

const keys = await generateSigningKeys();
const privateJwk = { ...keys.privateJwk, kid: "test-key" };
const publicJwk = { ...keys.publicJwk, kid: "test-key" };
const publicKeys: PublicKeyEntry[] = [{ kid: "test-key", jwk: publicJwk }];

test("FiveM JavaScript stub verifies tokens and decrypts executable payloads", async () => {
  const product: Product = {
    id: "prod_fivem",
    name: "FiveM test",
    serverPayload: "globalThis.__fivemServerRan = true;",
    clientPayload: "print('client')",
    chunkSize: 64,
    createdAt: new Date().toISOString()
  };
  const sessionSecret = bytesToBase64Url(randomBytes(32));
  const payloadPackage = await encryptProductPayload(product, sessionSecret, "ses_fivem", privateJwk, "test-key");
  const source = stub.decryptPayload(payloadPackage, sessionSecret, publicKeys);
  expect(source).toBe(product.serverPayload);
  const context: { __fivemServerRan?: boolean } = {};
  runInNewContext(source, context);
  expect(context.__fivemServerRan).toBe(true);
  const ticket = await signToken(privateJwk, "test-key", { sessionId: "ses_fivem" });
  expect(stub.verifyToken(ticket, publicKeys)).toEqual(ticket.payload);
  const tampered = { ...payloadPackage, payload: { ...payloadPackage.payload, chunkCount: 999 } };
  expect(() => stub.decryptPayload(tampered, sessionSecret, publicKeys)).toThrow("invalid_signature");
});
