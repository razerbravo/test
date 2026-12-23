import { mkdir, writeFile } from "node:fs/promises";
import { generateSigningKeys } from "../src/crypto.ts";

const keys = await generateSigningKeys();
const kid = crypto.randomUUID();
const privateJwk = { ...keys.privateJwk, kid };
const publicJwk = { ...keys.publicJwk, kid };
const publicKeyRing = [{ kid, jwk: publicJwk }];

await mkdir("keys", { recursive: true, mode: 0o700 });
await writeFile("keys/private.json", JSON.stringify(privateJwk), { mode: 0o600 });
await writeFile("keys/public.json", JSON.stringify(publicKeyRing, null, 2), { mode: 0o600 });
console.log("Generated keys/private.json and keys/public.json. Configure them as secrets and do not commit keys/.");
