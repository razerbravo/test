import { verifyToken } from "./tokens.ts";
import type { LicenseClaims, LicenseToken, PublicKeyEntry } from "./types.ts";

export interface ManifestInput {
  authUrl: string;
  licenseToken: LicenseToken;
  publicKeys: PublicKeyEntry[];
  instanceId?: string;
  ipHint?: string;
}

function luaString(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}

export async function renderManifest(input: ManifestInput): Promise<string> {
  await verifyToken<LicenseClaims>(input.licenseToken, input.publicKeys);
  const tokenJson = JSON.stringify(input.licenseToken);
  const publicKeysJson = JSON.stringify(input.publicKeys);
  return [
    "fx_version 'cerulean'",
    "game 'gta5'",
    "server_script 'server/index.js'",
    "client_script 'client.lua'",
    `auth_url '${luaString(input.authUrl)}'`,
    `license_token '${luaString(tokenJson)}'`,
    `public_keys_json '${luaString(publicKeysJson)}'`,
    `instance_id '${luaString(input.instanceId ?? "")}'`,
    `ip_hint '${luaString(input.ipHint ?? "")}'`,
    ""
  ].join("\n");
}
