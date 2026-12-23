import { readFile, writeFile } from "node:fs/promises";
import { renderManifest } from "../src/manifest.ts";
import type { LicenseToken, PublicKeyEntry } from "../src/types.ts";

const args = process.argv.slice(2);

function arg(name: string): string | undefined {
  const index = args.indexOf(`--${name}`);
  return index >= 0 ? args[index + 1] : undefined;
}

const authUrl = arg("auth-url");
const licenseTokenFile = arg("license-token-file");
const publicKeysFile = arg("public-keys-file");
const output = arg("output") ?? "fxmanifest.lua";
const instanceId = arg("instance-id") ?? "";
const ipHint = arg("ip-hint") ?? "";

if (!authUrl || !licenseTokenFile || !publicKeysFile) {
  console.error("Usage: bun run manifest:render --auth-url URL --license-token-file TOKEN.json --public-keys-file KEYS.json [--instance-id ID] [--ip-hint IP] [--output fxmanifest.lua]");
  process.exit(1);
}

const licenseToken = JSON.parse(await readFile(licenseTokenFile, "utf8")) as LicenseToken;
const publicKeys = JSON.parse(await readFile(publicKeysFile, "utf8")) as PublicKeyEntry[];
const manifest = await renderManifest({ authUrl, licenseToken, publicKeys, instanceId, ipHint });
await writeFile(output, manifest, { mode: 0o600 });
console.log(`Wrote ${output}`);
