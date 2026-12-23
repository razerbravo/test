import { expect, test } from "bun:test";
import { generateSigningKeys } from "../src/crypto.ts";
import { renderManifest } from "../src/manifest.ts";
import { signToken } from "../src/tokens.ts";
import type { LicenseClaims, PublicKeyEntry } from "../src/types.ts";

const keys = await generateSigningKeys();
const privateJwk = { ...keys.privateJwk, kid: "test-key" };
const publicJwk = { ...keys.publicJwk, kid: "test-key" };
const publicKeys: PublicKeyEntry[] = [{ kid: "test-key", jwk: publicJwk }];
const claims: LicenseClaims = {
  licenseId: "lic_test",
  productId: "prod_test",
  expiresAt: "2027-01-01T00:00:00.000Z",
  issuedAt: "2026-12-23T00:00:00.000Z",
  instanceId: "server-01",
  ipHint: "192.0.2.10"
};

test("renders a signature-verified manifest", async () => {
  const token = await signToken(privateJwk, "test-key", claims);
  const manifest = await renderManifest({
    authUrl: "https://auth.razerbravo.test",
    licenseToken: token,
    publicKeys,
    instanceId: "server-01",
    ipHint: "192.0.2.10"
  });
  expect(manifest).toContain("fx_version 'cerulean'");
  expect(manifest).toContain(`license_token '${JSON.stringify(token)}'`);
  expect(manifest).toContain(`public_keys_json '${JSON.stringify(publicKeys)}'`);
  expect(manifest).toContain("instance_id 'server-01'");
});

test("rejects a token with an invalid signature", async () => {
  const token = await signToken(privateJwk, "test-key", claims);
  await expect(renderManifest({
    authUrl: "https://auth.razerbravo.test",
    licenseToken: { ...token, signature: "invalid" },
    publicKeys
  })).rejects.toThrow();
});
