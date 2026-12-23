import { base64UrlToBytes, bytesToBase64Url, encodeText, importPrivateKey, importPublicKey, stableStringify } from "./crypto.ts";
import type { Jwk, PublicKeyEntry, SignedToken } from "./types.ts";

export async function signToken<T>(privateJwk: Jwk, kid: string, payload: T): Promise<SignedToken<T>> {
  const key = await importPrivateKey(privateJwk);
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, encodeText(stableStringify(payload)));
  return {
    payload,
    kid,
    signature: bytesToBase64Url(new Uint8Array(signature))
  };
}

export async function verifyToken<T>(token: SignedToken<T>, publicKeys: PublicKeyEntry[]): Promise<T> {
  const entry = publicKeys.find((candidate) => candidate.kid === token.kid);
  if (entry === undefined) throw new Error("unknown_key");
  const key = await importPublicKey(entry.jwk);
  const valid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    base64UrlToBytes(token.signature),
    encodeText(stableStringify(token.payload))
  );
  if (!valid) throw new Error("invalid_signature");
  return token.payload;
}
