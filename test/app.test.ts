import { describe, expect, test } from "bun:test";
import { strToU8, zipSync } from "fflate";
import { createApp } from "../src/app.ts";
import { generateSigningKeys } from "../src/crypto.ts";
import { decryptProductPayload } from "../src/payload.ts";
import { MemoryStore } from "../src/store.ts";
import { verifyToken } from "../src/tokens.ts";
import type { Env, LicenseRecord, LicenseToken, ProductSummary, PublicKeyEntry, RiskEvent, SessionClaims } from "../src/types.ts";

type App = ReturnType<typeof createApp>;

interface Fixture {
  app: App;
  cookie: string;
  product: ProductSummary;
  license: LicenseRecord;
  token: LicenseToken;
  publicKeys: PublicKeyEntry[];
  serverPayload: string;
}

function call(app: App, path: string, init: RequestInit = {}): Promise<Response> {
  return app.fetch(new Request(`https://auth.test${path}`, init));
}

function post(body: unknown, cookie?: string): RequestInit {
  return {
    method: "POST",
    headers: { "content-type": "application/json", ...(cookie ? { cookie } : {}) },
    body: JSON.stringify(body)
  };
}

async function login(app: App): Promise<string> {
  const response = await call(app, "/api/admin/login", post({ password: "test-admin-password" }));
  expect(response.status).toBe(200);
  const setCookie = response.headers.get("set-cookie");
  expect(setCookie).toContain("HttpOnly");
  return setCookie!.split(";")[0];
}

async function createFixture(): Promise<Fixture> {
  const keys = await generateSigningKeys();
  const privateJwk = { ...keys.privateJwk, kid: "test-key" };
  const publicJwk = { ...keys.publicJwk, kid: "test-key" };
  const publicKeys: PublicKeyEntry[] = [{ kid: "test-key", jwk: publicJwk }];
  const env: Env = {
    ADMIN_PASSWORD: "test-admin-password",
    LICENSE_PRIVATE_KEY_JWK: JSON.stringify(privateJwk),
    LICENSE_PUBLIC_KEYS_JSON: JSON.stringify(publicKeys),
    CHUNK_SIZE: "64",
    SESSION_TTL_SECONDS: "900"
  };
  const app = createApp(env, new MemoryStore());
  const cookie = await login(app);
  const serverPayload = "server π code ".repeat(40);
  const productResponse = await call(app, "/api/admin/products", post({
    name: "Test product",
    serverPayload,
    clientPayload: "client π code",
    chunkSize: 64
  }, cookie));
  expect(productResponse.status).toBe(201);
  const productBody = await productResponse.json() as { product: ProductSummary };
  const licenseResponse = await call(app, "/api/admin/licenses", post({
    productId: productBody.product.id,
    expiresInDays: 30,
    instanceId: "instance-a",
    ipHint: "192.0.2.10"
  }, cookie));
  expect(licenseResponse.status).toBe(201);
  const licenseBody = await licenseResponse.json() as { license: LicenseRecord; token: LicenseToken };
  return {
    app,
    cookie,
    product: productBody.product,
    license: licenseBody.license,
    token: licenseBody.token,
    publicKeys,
    serverPayload
  };
}

function createSession(fixture: Fixture, token: LicenseToken = fixture.token, instanceId = "instance-a", ipHint = "192.0.2.10"): Promise<Response> {
  return call(fixture.app, "/api/v1/sessions", post({ token, instanceId, ipHint }));
}

describe("auth dashboard API", () => {
  test("rejects invalid credentials and unauthorized admin requests", async () => {
    const keys = await generateSigningKeys();
    const app = createApp({ ADMIN_PASSWORD: "test-admin-password", LICENSE_PRIVATE_KEY_JWK: JSON.stringify(keys.privateJwk) }, new MemoryStore());
    const wrongLogin = await call(app, "/api/admin/login", post({ password: "wrong" }));
    expect(wrongLogin.status).toBe(401);
    const unauthorized = await call(app, "/api/admin/products");
    expect(unauthorized.status).toBe(401);
  });

  test("supports the complete license, session, payload, validation, and client flow", async () => {
    const fixture = await createFixture();
    const sessionResponse = await createSession(fixture);
    expect(sessionResponse.status).toBe(201);
    const session = await sessionResponse.json() as { ticket: import("../src/types.ts").SessionTicket; sessionSecret: string; payload: import("../src/types.ts").PayloadPackage };
    expect(await decryptProductPayload(session.payload, session.sessionSecret, fixture.publicKeys)).toBe(fixture.serverPayload);
    const ticketClaims = await verifyToken<SessionClaims>(session.ticket, fixture.publicKeys);
    expect(ticketClaims.licenseId).toBe(fixture.license.id);
    const validation = await call(fixture.app, "/api/v1/sessions/validate", post({ ticket: session.ticket }));
    expect(validation.status).toBe(200);
    expect((await validation.json() as { valid: boolean }).valid).toBe(true);
    const clientResponse = await call(fixture.app, `/api/v1/products/${fixture.product.id}/client`);
    expect(clientResponse.status).toBe(200);
    const clientBody = await clientResponse.json() as { package: import("../src/types.ts").ClientPackage };
    const clientClaims = await verifyToken(clientBody.package, fixture.publicKeys);
    expect(clientClaims.payload).toBe("client π code");
    expect(JSON.stringify(clientBody)).not.toContain(session.sessionSecret);
  });

  test("uploads a FiveM resource ZIP and delivers its server payload", async () => {
    const fixture = await createFixture();
    const archive = zipSync({
      "fxmanifest.lua": strToU8("fx_version 'cerulean'\nserver_script 'server/main.js'\nclient_script 'client.lua'"),
      "server/main.js": strToU8("globalThis.__uploadedServer = true;"),
      "client.lua": strToU8("print('uploaded client')")
    });
    const upload = await call(fixture.app, "/api/admin/products/upload?name=Uploaded&chunkSize=64", {
      method: "POST",
      headers: { cookie: fixture.cookie, "content-type": "application/zip" },
      body: archive
    });
    expect(upload.status).toBe(201);
    const uploaded = await upload.json() as { product: ProductSummary };
    const licenseResponse = await call(fixture.app, "/api/admin/licenses", post({ productId: uploaded.product.id, expiresInDays: 30 }, fixture.cookie));
    expect(licenseResponse.status).toBe(201);
    const licenseBody = await licenseResponse.json() as { token: LicenseToken };
    const sessionResponse = await call(fixture.app, "/api/v1/sessions", post({ token: licenseBody.token }));
    expect(sessionResponse.status).toBe(201);
    const session = await sessionResponse.json() as { sessionSecret: string; payload: import("../src/types.ts").PayloadPackage };
    expect(await decryptProductPayload(session.payload, session.sessionSecret, fixture.publicKeys)).toBe("globalThis.__uploadedServer = true;");
  });

  test("revocation invalidates existing and new sessions", async () => {
    const fixture = await createFixture();
    const sessionResponse = await createSession(fixture);
    expect(sessionResponse.status).toBe(201);
    const session = await sessionResponse.json() as { ticket: import("../src/types.ts").SessionTicket };
    const revoke = await call(fixture.app, `/api/admin/licenses/${fixture.license.id}/revoke`, post({}, fixture.cookie));
    expect(revoke.status).toBe(200);
    const validation = await call(fixture.app, "/api/v1/sessions/validate", post({ ticket: session.ticket }));
    expect(validation.status).toBe(401);
    const newSession = await createSession(fixture);
    expect(newSession.status).toBe(401);
  });

  test("records binding risks and requires a new token after rebinding", async () => {
    const fixture = await createFixture();
    const mismatch = await createSession(fixture, fixture.token, "instance-b", "192.0.2.10");
    expect(mismatch.status).toBe(409);
    expect((await mismatch.json() as { error: { code: string } }).error.code).toBe("binding_mismatch");
    const risksResponse = await call(fixture.app, "/api/admin/risks", { headers: { cookie: fixture.cookie } });
    const risks = await risksResponse.json() as { risks: RiskEvent[] };
    expect(risks.risks.some((risk) => risk.type === "binding_mismatch")).toBe(true);
    const rebind = await call(fixture.app, `/api/admin/licenses/${fixture.license.id}/rebind`, post({ instanceId: "instance-b", ipHint: "192.0.2.20" }, fixture.cookie));
    expect(rebind.status).toBe(200);
    const rebindBody = await rebind.json() as { token: LicenseToken };
    const oldToken = await createSession(fixture, fixture.token, "instance-b", "192.0.2.20");
    expect(oldToken.status).toBe(409);
    expect((await oldToken.json() as { error: { code: string } }).error.code).toBe("rebind_required");
    const newToken = await createSession(fixture, rebindBody.token, "instance-b", "192.0.2.20");
    expect(newToken.status).toBe(201);
  });

  test("flags concurrent sessions", async () => {
    const fixture = await createFixture();
    expect((await createSession(fixture)).status).toBe(201);
    expect((await createSession(fixture)).status).toBe(201);
    const risksResponse = await call(fixture.app, "/api/admin/risks", { headers: { cookie: fixture.cookie } });
    const risks = await risksResponse.json() as { risks: RiskEvent[] };
    expect(risks.risks.some((risk) => risk.type === "concurrent_session")).toBe(true);
  });
});
