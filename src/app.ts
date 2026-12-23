import { bytesToBase64Url, isPublicKeyEntry, publicJwkFromPrivate, randomBytes, randomId, timingSafeEqual } from "./crypto.ts";
import { dashboardHtml } from "./dashboard.ts";
import { createClientPackage, encryptProductPayload } from "./payload.ts";
import { parseResourceZip } from "./resource.ts";
import { signToken, verifyToken } from "./tokens.ts";
import type { AdminSession, Env, Jwk, LicenseClaims, LicenseRecord, LicenseToken, Product, ProductSummary, PublicKeyEntry, RiskEvent, SessionClaims, SessionRecord, SessionTicket, SignedToken, Store } from "./types.ts";

class HttpError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
    this.name = "HttpError";
  }
}

function json(value: unknown, init: ResponseInit = {}): Response {
  const headers = new Headers(init.headers);
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("cache-control", "no-store");
  return new Response(JSON.stringify(value), { ...init, headers });
}

function nowIso(): string {
  return new Date().toISOString();
}

function futureIso(seconds: number): string {
  return new Date(Date.now() + seconds * 1000).toISOString();
}

function isExpired(value: string): boolean {
  const timestamp = new Date(value).getTime();
  return !Number.isFinite(timestamp) || timestamp <= Date.now();
}

async function readJson(request: Request): Promise<Record<string, unknown>> {
  let value: unknown;
  try {
    value = await request.json();
  } catch {
    throw new HttpError(400, "invalid_json", "Request body must be valid JSON.");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new HttpError(400, "invalid_json", "Request body must be a JSON object.");
  }
  return value as Record<string, unknown>;
}

function requiredString(body: Record<string, unknown>, key: string, maxLength: number): string {
  const value = body[key];
  if (typeof value !== "string" || value.length === 0) {
    throw new HttpError(400, "invalid_field", `${key} must be a non-empty string.`);
  }
  if (value.length > maxLength) {
    throw new HttpError(400, "invalid_field", `${key} exceeds ${maxLength} characters.`);
  }
  return value;
}

function optionalString(body: Record<string, unknown>, key: string, maxLength = 200): string | null {
  const value = body[key];
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") {
    throw new HttpError(400, "invalid_field", `${key} must be a string.`);
  }
  if (value.length > maxLength) {
    throw new HttpError(400, "invalid_field", `${key} exceeds ${maxLength} characters.`);
  }
  return value;
}

function optionalNumber(body: Record<string, unknown>, key: string, min: number, max: number, fallback: number): number {
  const value = body[key];
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new HttpError(400, "invalid_field", `${key} must be an integer between ${min} and ${max}.`);
  }
  return value;
}

function tokenField<T>(body: Record<string, unknown>, key: string): SignedToken<T> {
  const value = body[key];
  if (typeof value !== "object" || value === null) {
    throw new HttpError(400, "invalid_field", `${key} must be a signed token.`);
  }
  const token = value as SignedToken<T>;
  if (typeof token.kid !== "string" || typeof token.signature !== "string" || typeof token.payload !== "object" || token.payload === null) {
    throw new HttpError(400, "invalid_field", `${key} is not a valid signed token.`);
  }
  return token;
}

function parseCookies(header: string): Record<string, string> {
  const cookies: Record<string, string> = {};
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    const key = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();
    if (key.length > 0) cookies[key] = decodeURIComponent(value);
  }
  return cookies;
}

function clientIp(request: Request): string | null {
  const cloudflare = request.headers.get("cf-connecting-ip");
  if (cloudflare) return cloudflare;
  const forwarded = request.headers.get("x-forwarded-for");
  if (forwarded) return forwarded.split(",")[0]?.trim() || null;
  return null;
}

function currentKey(env: Env): { privateJwk: Jwk; kid: string } {
  if (!env.LICENSE_PRIVATE_KEY_JWK) {
    throw new HttpError(503, "kms_not_configured", "LICENSE_PRIVATE_KEY_JWK secret is not configured.");
  }
  try {
    const jwk = JSON.parse(env.LICENSE_PRIVATE_KEY_JWK) as Jwk;
    if (typeof jwk.kty !== "string" || typeof jwk.d !== "string") throw new Error("invalid_jwk");
    return { privateJwk: jwk, kid: jwk.kid ?? "current" };
  } catch {
    throw new HttpError(503, "kms_not_configured", "LICENSE_PRIVATE_KEY_JWK must contain a valid private JWK.");
  }
}

function publicKeys(env: Env): PublicKeyEntry[] {
  if (env.LICENSE_PUBLIC_KEYS_JSON) {
    try {
      const parsed: unknown = JSON.parse(env.LICENSE_PUBLIC_KEYS_JSON);
      if (!Array.isArray(parsed) || !parsed.every(isPublicKeyEntry)) throw new Error("invalid_key_ring");
      return parsed;
    } catch {
      throw new HttpError(503, "kms_not_configured", "LICENSE_PUBLIC_KEYS_JSON must contain a valid public key ring.");
    }
  }
  const current = currentKey(env);
  return [{ kid: current.kid, jwk: publicJwkFromPrivate(current.privateJwk) }];
}

function defaultChunkSize(env: Env): number {
  const value = Number(env.CHUNK_SIZE ?? "512");
  return Number.isInteger(value) && value >= 64 && value <= 4096 ? value : 512;
}

function sessionTtlSeconds(env: Env): number {
  const value = Number(env.SESSION_TTL_SECONDS ?? "900");
  return Number.isInteger(value) && value >= 60 && value <= 86400 ? value : 900;
}

const productKey = (id: string) => `product:${id}`;
const licenseKey = (id: string) => `license:${id}`;
const sessionKey = (id: string) => `session:${id}`;
const sessionIndexKey = (licenseId: string, sessionId: string) => `licenseSessionIndex:${licenseId}:${sessionId}`;
const riskKey = (id: string) => `risk:${id}`;
const adminKey = (id: string) => `admin:${id}`;

function productSummary(product: Product): ProductSummary {
  return { id: product.id, name: product.name, chunkSize: product.chunkSize, createdAt: product.createdAt };
}

async function storeProduct(store: Store, input: { name: string; serverPayload: string; clientPayload: string; chunkSize: number }): Promise<Product> {
  const product: Product = {
    id: `prod_${randomId()}`,
    name: input.name,
    serverPayload: input.serverPayload,
    clientPayload: input.clientPayload,
    chunkSize: input.chunkSize,
    createdAt: nowIso()
  };
  await store.set(productKey(product.id), product);
  return product;
}

async function sessionsForLicense(store: Store, licenseId: string): Promise<SessionRecord[]> {
  const ids = await store.list<string>(`licenseSessionIndex:${licenseId}:`);
  const sessions = await Promise.all(ids.map((id) => store.get<SessionRecord>(sessionKey(id))));
  return sessions.filter((session): session is SessionRecord => session !== null);
}

async function invalidateSessions(store: Store, licenseId: string): Promise<void> {
  const sessions = await sessionsForLicense(store, licenseId);
  await Promise.all(sessions.map(async (session) => {
    if (session.status === "active") {
      session.status = "revoked";
      await store.set(sessionKey(session.id), session);
    }
  }));
}

async function recordRisk(store: Store, licenseId: string | null, sessionId: string | null, type: string, metadata: Record<string, unknown>): Promise<void> {
  const event: RiskEvent = {
    id: `risk_${randomId()}`,
    licenseId,
    sessionId,
    type,
    createdAt: nowIso(),
    metadata
  };
  await store.set(riskKey(event.id), event);
}

async function requireAdmin(request: Request, store: Store): Promise<AdminSession> {
  const cookies = parseCookies(request.headers.get("cookie") ?? "");
  const id = cookies.admin_session;
  if (!id) throw new HttpError(401, "admin_required", "Administrator authentication is required.");
  const session = await store.get<AdminSession>(adminKey(id));
  if (session === null || isExpired(session.expiresAt)) {
    if (session !== null) await store.delete(adminKey(id));
    throw new HttpError(401, "admin_required", "Administrator session is invalid or expired.");
  }
  return session;
}

async function verifiedLicense(env: Env, token: LicenseToken): Promise<LicenseClaims> {
  try {
    return await verifyToken<LicenseClaims>(token, publicKeys(env));
  } catch {
    throw new HttpError(401, "invalid_license", "License signature verification failed.");
  }
}

async function verifiedSession(env: Env, ticket: SessionTicket): Promise<SessionClaims> {
  try {
    return await verifyToken<SessionClaims>(ticket, publicKeys(env));
  } catch {
    throw new HttpError(401, "invalid_ticket", "Session ticket signature verification failed.");
  }
}

export function createApp(env: Env, store: Store) {
  const fetch = async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    try {
      if (method === "GET" && path === "/api/health") {
        return json({ ok: true });
      }

      if (method === "GET" && (path === "/" || path === "/dashboard")) {
        return new Response(dashboardHtml(), { headers: { "content-type": "text/html; charset=utf-8" } });
      }

      if (method === "POST" && path === "/api/admin/login") {
        if (!env.ADMIN_PASSWORD) throw new HttpError(503, "auth_not_configured", "ADMIN_PASSWORD secret is not configured.");
        const body = await readJson(request);
        const password = requiredString(body, "password", 1000);
        if (!timingSafeEqual(password, env.ADMIN_PASSWORD)) {
          throw new HttpError(401, "invalid_credentials", "Invalid administrator credentials.");
        }
        const session: AdminSession = {
          id: randomId(),
          expiresAt: futureIso(8 * 60 * 60),
          createdAt: nowIso()
        };
        await store.set(adminKey(session.id), session);
        const secure = new URL(request.url).protocol === "https:" || request.headers.get("x-forwarded-proto") === "https";
        const cookie = `admin_session=${encodeURIComponent(session.id)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${8 * 60 * 60}${secure ? "; Secure" : ""}`;
        return json({ authenticated: true, expiresAt: session.expiresAt }, { headers: { "set-cookie": cookie } });
      }

      if (path.startsWith("/api/admin/")) {
        const admin = await requireAdmin(request, store);

        if (method === "GET" && path === "/api/admin/me") {
          return json({ authenticated: true, expiresAt: admin.expiresAt });
        }

        if (method === "POST" && path === "/api/admin/logout") {
          await store.delete(adminKey(admin.id));
          return json({ authenticated: false }, { headers: { "set-cookie": "admin_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" } });
        }

        if (method === "POST" && path === "/api/admin/products") {
          const body = await readJson(request);
          const product = await storeProduct(store, {
            name: requiredString(body, "name", 100),
            serverPayload: requiredString(body, "serverPayload", 1_000_000),
            clientPayload: requiredString(body, "clientPayload", 1_000_000),
            chunkSize: optionalNumber(body, "chunkSize", 64, 4096, defaultChunkSize(env))
          });
          return json({ product: productSummary(product) }, { status: 201 });
        }

        if (method === "POST" && path === "/api/admin/products/upload") {
          const name = url.searchParams.get("name")?.trim() || "Uploaded resource";
          if (name.length > 100) throw new HttpError(400, "invalid_field", "Resource name exceeds 100 characters.");
          const chunkSizeParam = url.searchParams.get("chunkSize");
          const chunkSize = chunkSizeParam === null ? defaultChunkSize(env) : Number(chunkSizeParam);
          if (!Number.isInteger(chunkSize) || chunkSize < 64 || chunkSize > 4096) {
            throw new HttpError(400, "invalid_field", "chunkSize must be an integer between 64 and 4096.");
          }
          let buffer: ArrayBuffer;
          try {
            buffer = await request.arrayBuffer();
          } catch {
            throw new HttpError(400, "invalid_resource", "Could not read the resource archive.");
          }
          if (buffer.byteLength === 0) throw new HttpError(400, "invalid_resource", "Resource archive is empty.");
          if (buffer.byteLength > 5_000_000) throw new HttpError(413, "resource_too_large", "Resource archive exceeds 5 MB.");
          let payloads: { serverPayload: string; clientPayload: string };
          try {
            payloads = parseResourceZip(buffer);
          } catch {
            throw new HttpError(400, "invalid_resource", "ZIP must contain one fxmanifest.lua and exactly one server_script and one client_script.");
          }
          const product = await storeProduct(store, { name, ...payloads, chunkSize });
          return json({ product: productSummary(product) }, { status: 201 });
        }

        if (method === "GET" && path === "/api/admin/products") {
          const products = await store.list<Product>("product:");
          return json({ products: products.map(productSummary) });
        }

        if (method === "POST" && path === "/api/admin/licenses") {
          const body = await readJson(request);
          const productId = requiredString(body, "productId", 200);
          const product = await store.get<Product>(productKey(productId));
          if (product === null) throw new HttpError(404, "product_not_found", "Product not found.");
          const current = currentKey(env);
          const expiresInDays = optionalNumber(body, "expiresInDays", 1, 365, 30);
          const license: LicenseRecord = {
            id: `lic_${randomId()}`,
            productId,
            expiresAt: futureIso(expiresInDays * 24 * 60 * 60),
            status: "active",
            instanceId: optionalString(body, "instanceId"),
            ipHint: optionalString(body, "ipHint"),
            createdAt: nowIso(),
            keyId: current.kid
          };
          await store.set(licenseKey(license.id), license);
          const claims: LicenseClaims = {
            licenseId: license.id,
            productId: license.productId,
            expiresAt: license.expiresAt,
            issuedAt: license.createdAt,
            instanceId: license.instanceId,
            ipHint: license.ipHint
          };
          const token = await signToken(current.privateJwk, current.kid, claims);
          return json({ license, token }, { status: 201 });
        }

        if (method === "GET" && path === "/api/admin/licenses") {
          const licenses = await store.list<LicenseRecord>("license:");
          licenses.sort((left, right) => right.createdAt.localeCompare(left.createdAt));
          return json({ licenses });
        }

        if (method === "GET" && path === "/api/admin/risks") {
          const licenseId = url.searchParams.get("licenseId");
          const risks = await store.list<RiskEvent>("risk:");
          const filtered = licenseId === null ? risks : risks.filter((risk) => risk.licenseId === licenseId);
          filtered.sort((left, right) => right.createdAt.localeCompare(left.createdAt));
          return json({ risks: filtered.slice(0, 100) });
        }

        const licenseAction = path.match(/^\/api\/admin\/licenses\/([A-Za-z0-9_-]+)\/(revoke|rebind)$/);
        if (method === "POST" && licenseAction !== null) {
          const license = await store.get<LicenseRecord>(licenseKey(licenseAction[1]));
          if (license === null) throw new HttpError(404, "license_not_found", "License not found.");
          if (licenseAction[2] === "revoke") {
            license.status = "revoked";
            await store.set(licenseKey(license.id), license);
            await invalidateSessions(store, license.id);
            return json({ license });
          }
          const body = await readJson(request);
          license.instanceId = optionalString(body, "instanceId");
          license.ipHint = optionalString(body, "ipHint");
          const current = currentKey(env);
          license.keyId = current.kid;
          await store.set(licenseKey(license.id), license);
          await invalidateSessions(store, license.id);
          const claims: LicenseClaims = {
            licenseId: license.id,
            productId: license.productId,
            expiresAt: license.expiresAt,
            issuedAt: license.createdAt,
            instanceId: license.instanceId,
            ipHint: license.ipHint
          };
          const token = await signToken(current.privateJwk, current.kid, claims);
          return json({ license, token });
        }
      }

      if (method === "POST" && path === "/api/v1/sessions") {
        const body = await readJson(request);
        const token = tokenField<LicenseClaims>(body, "token");
        const claims = await verifiedLicense(env, token);
        const license = await store.get<LicenseRecord>(licenseKey(claims.licenseId));
        if (license === null || license.productId !== claims.productId) {
          throw new HttpError(401, "invalid_license", "License is not recognized.");
        }
        if (license.status !== "active" || isExpired(license.expiresAt) || isExpired(claims.expiresAt) || license.expiresAt !== claims.expiresAt) {
          throw new HttpError(401, "invalid_license", "License is expired, revoked, or stale.");
        }
        if (license.instanceId !== claims.instanceId || license.ipHint !== claims.ipHint) {
          throw new HttpError(409, "rebind_required", "License binding changed; request a new license token.");
        }
        const product = await store.get<Product>(productKey(license.productId));
        if (product === null) throw new HttpError(404, "product_not_found", "Product not found.");
        const instanceId = optionalString(body, "instanceId");
        const ipHint = optionalString(body, "ipHint") ?? clientIp(request);
        const instanceMismatch = license.instanceId !== null && license.instanceId !== instanceId;
        const ipMismatch = license.ipHint !== null && license.ipHint !== ipHint;
        if (instanceMismatch || ipMismatch) {
          await recordRisk(store, license.id, null, "binding_mismatch", { instanceMismatch, ipMismatch });
          throw new HttpError(409, "binding_mismatch", "License binding does not match this session request.");
        }
        const existingSessions = await sessionsForLicense(store, license.id);
        const activeSessions = existingSessions.filter((session) => session.status === "active" && !isExpired(session.expiresAt));
        if (activeSessions.length > 0) {
          await recordRisk(store, license.id, null, "concurrent_session", { activeSessions: activeSessions.length });
        }
        const current = currentKey(env);
        const session: SessionRecord = {
          id: `ses_${randomId()}`,
          licenseId: license.id,
          productId: license.productId,
          expiresAt: new Date(Math.min(new Date(license.expiresAt).getTime(), Date.now() + sessionTtlSeconds(env) * 1000)).toISOString(),
          createdAt: nowIso(),
          lastSeenAt: nowIso(),
          status: "active",
          instanceId,
          ipHint
        };
        await store.set(sessionKey(session.id), session);
        await store.set(sessionIndexKey(license.id, session.id), session.id);
        const ticketClaims: SessionClaims = {
          sessionId: session.id,
          licenseId: license.id,
          productId: license.productId,
          expiresAt: session.expiresAt,
          nonce: randomId()
        };
        const ticket = await signToken(current.privateJwk, current.kid, ticketClaims);
        const sessionSecret = bytesToBase64Url(randomBytes(32));
        const payload = await encryptProductPayload(product, sessionSecret, session.id, current.privateJwk, current.kid);
        return json({ ticket, sessionSecret, payload }, { status: 201 });
      }

      if (method === "POST" && path === "/api/v1/sessions/validate") {
        const body = await readJson(request);
        const ticket = tokenField<SessionClaims>(body, "ticket");
        const claims = await verifiedSession(env, ticket);
        const session = await store.get<SessionRecord>(sessionKey(claims.sessionId));
        if (session === null || session.licenseId !== claims.licenseId || session.productId !== claims.productId || session.expiresAt !== claims.expiresAt) {
          throw new HttpError(401, "invalid_ticket", "Session ticket is not recognized.");
        }
        const license = await store.get<LicenseRecord>(licenseKey(session.licenseId));
        if (session.status !== "active" || license === null || license.status !== "active" || isExpired(session.expiresAt) || isExpired(license.expiresAt)) {
          if (session.status === "active") {
            session.status = "revoked";
            await store.set(sessionKey(session.id), session);
          }
          throw new HttpError(401, "session_invalid", "Session is not active.");
        }
        session.lastSeenAt = nowIso();
        await store.set(sessionKey(session.id), session);
        return json({ valid: true, sessionId: session.id, expiresAt: session.expiresAt });
      }

      const clientRoute = path.match(/^\/api\/v1\/products\/([A-Za-z0-9_-]+)\/client$/);
      if (method === "GET" && clientRoute !== null) {
        const product = await store.get<Product>(productKey(clientRoute[1]));
        if (product === null) throw new HttpError(404, "product_not_found", "Product not found.");
        const current = currentKey(env);
        const clientPackage = await createClientPackage(product, current.privateJwk, current.kid);
        return json({ package: clientPackage });
      }

      throw new HttpError(404, "not_found", "Not found.");
    } catch (error) {
      if (error instanceof HttpError) {
        return json({ error: { code: error.code, message: error.message } }, { status: error.status });
      }
      return json({ error: { code: "internal_error", message: "Internal server error." } }, { status: 500 });
    }
  };

  return { fetch };
}
