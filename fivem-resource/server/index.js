const crypto = require("crypto");
const http = require("http");
const https = require("https");

function stableStringify(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map((entry) => stableStringify(entry)).join(",")}]`;
  const record = value;
  const entries = Object.keys(record).sort().filter((key) => record[key] !== undefined).map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`);
  return `{${entries.join(",")}}`;
}

function verifyToken(token, publicKeys) {
  const entry = publicKeys.find((candidate) => candidate.kid === token.kid);
  if (!entry) throw new Error("unknown_key");
  const key = crypto.createPublicKey({ key: entry.jwk, format: "jwk" });
  const valid = crypto.verify(
    "sha256",
    Buffer.from(stableStringify(token.payload), "utf8"),
    { key, dsaEncoding: "ieee-p1363" },
    Buffer.from(token.signature, "base64url")
  );
  if (!valid) throw new Error("invalid_signature");
  return token.payload;
}

function deriveChunkKey(sessionSecret, sessionId, productId, chunkIndex) {
  return Buffer.from(crypto.hkdfSync(
    "sha256",
    Buffer.from(sessionSecret, "base64url"),
    Buffer.from(sessionId, "utf8"),
    Buffer.from(`fivem-payload:${productId}:${chunkIndex}`, "utf8"),
    32
  ));
}

function decryptPayload(payloadPackage, sessionSecret, publicKeys) {
  const manifest = verifyToken(payloadPackage, publicKeys);
  if (manifest.chunkCount !== manifest.chunks.length) throw new Error("invalid_chunk_count");
  const orderedChunks = [...manifest.chunks].sort((left, right) => left.index - right.index);
  const plaintextChunks = [];
  for (let index = 0; index < orderedChunks.length; index += 1) {
    const chunk = orderedChunks[index];
    if (chunk.index !== index) throw new Error("invalid_chunk_order");
    const key = deriveChunkKey(sessionSecret, manifest.sessionId, manifest.productId, chunk.index);
    const data = Buffer.from(chunk.data, "base64url");
    if (data.length < 16) throw new Error("invalid_chunk");
    const ciphertext = data.subarray(0, data.length - 16);
    const tag = data.subarray(data.length - 16);
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(chunk.iv, "base64url"));
    const additionalData = Buffer.from(`${manifest.productId}:${manifest.sessionId}:${chunk.index}`, "utf8");
    if (typeof decipher.setAdditionalAuthData === "function") {
      decipher.setAdditionalAuthData(additionalData);
    } else {
      decipher.setAAD(additionalData);
    }
    decipher.setAuthTag(tag);
    plaintextChunks.push(Buffer.concat([decipher.update(ciphertext), decipher.final()]));
  }
  return Buffer.concat(plaintextChunks).toString("utf8");
}

function requestJson(url, options = {}) {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    const transport = target.protocol === "https:" ? https : http;
    const body = options.body === undefined ? null : JSON.stringify(options.body);
    const headers = { ...(options.headers || {}) };
    if (body !== null) {
      headers["content-type"] = "application/json";
      headers["content-length"] = Buffer.byteLength(body);
    }
    const request = transport.request(target, { method: options.method || "GET", headers }, (response) => {
      let data = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => { data += chunk; });
      response.on("end", () => {
        let parsed;
        try {
          parsed = data ? JSON.parse(data) : {};
        } catch {
          reject(new Error("invalid_auth_response"));
          return;
        }
        resolve({ status: response.statusCode, body: parsed });
      });
    });
    request.on("error", reject);
    if (body !== null) request.write(body);
    request.end();
  });
}

async function main() {
  const resourceName = GetCurrentResourceName();
  const authUrl = GetResourceMetadata(resourceName, "auth_url", 0);
  const licenseTokenJson = GetResourceMetadata(resourceName, "license_token", 0);
  const publicKeysJson = GetResourceMetadata(resourceName, "public_keys_json", 0);
  const instanceId = GetResourceMetadata(resourceName, "instance_id", 0) || null;
  const ipHint = GetResourceMetadata(resourceName, "ip_hint", 0) || null;
  if (!authUrl || !licenseTokenJson || !publicKeysJson) throw new Error("missing_resource_metadata");
  const baseUrl = authUrl.replace(/\/+$/, "");
  const licenseToken = JSON.parse(licenseTokenJson);
  const publicKeys = JSON.parse(publicKeysJson);
  const sessionResponse = await requestJson(`${baseUrl}/api/v1/sessions`, {
    method: "POST",
    body: { token: licenseToken, instanceId, ipHint }
  });
  if (sessionResponse.status !== 201) throw new Error(sessionResponse.body.error?.message || "session_request_failed");
  const { ticket, sessionSecret, payload } = sessionResponse.body;
  const ticketClaims = verifyToken(ticket, publicKeys);
  const serverSource = decryptPayload(payload, sessionSecret, publicKeys);
  eval(serverSource);
  const clientResponse = await requestJson(`${baseUrl}/api/v1/products/${ticketClaims.productId}/client`);
  if (clientResponse.status !== 200) throw new Error(clientResponse.body.error?.message || "client_request_failed");
  const clientClaims = verifyToken(clientResponse.body.package, publicKeys);
  if (clientClaims.productId !== ticketClaims.productId) throw new Error("client_product_mismatch");
  if (typeof emit === "function") {
    emit("auth:loadClient", clientClaims.payload);
  } else if (typeof TriggerClientEvent === "function") {
    TriggerClientEvent("auth:loadClient", -1, clientClaims.payload);
  } else {
    throw new Error("client_event_unavailable");
  }
  setInterval(() => {
    requestJson(`${baseUrl}/api/v1/sessions/validate`, { method: "POST", body: { ticket } })
      .then((response) => {
        if (response.status !== 200) console.error("License session is no longer valid");
      })
      .catch((error) => console.error(`License validation failed: ${error.message}`));
  }, 60000);
}

if (typeof GetCurrentResourceName === "function" && typeof GetResourceMetadata === "function") {
  main().catch((error) => console.error(`Licensed resource failed to start: ${error.message}`));
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { stableStringify, verifyToken, decryptPayload, requestJson };
}
