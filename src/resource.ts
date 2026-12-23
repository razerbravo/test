import { strFromU8, unzipSync } from "fflate";

function normalizePath(path: string): string {
  const normalized = path.replace(/\\/g, "/");
  if (normalized.startsWith("/")) throw new Error("absolute_path");
  const parts = normalized.split("/");
  const result: string[] = [];
  for (const part of parts) {
    if (part === "" || part === ".") continue;
    if (part === "..") throw new Error("invalid_path");
    result.push(part);
  }
  return result.join("/");
}

function scriptDirectives(manifest: string, directive: string): string[] {
  const regex = new RegExp(`^\\s*${directive}\\s+['"]([^'"]+)['"]`, "gm");
  return [...manifest.matchAll(regex)].map((match) => match[1]);
}

export function parseResourceZip(buffer: ArrayBuffer): { serverPayload: string; clientPayload: string } {
  let entries: ReturnType<typeof unzipSync>;
  try {
    entries = unzipSync(new Uint8Array(buffer));
  } catch {
    throw new Error("invalid_zip");
  }
  const files = new Map<string, string>();
  for (const [path, data] of Object.entries(entries)) {
    if (path.endsWith("/")) continue;
    files.set(normalizePath(path), strFromU8(data));
  }
  const manifests = [...files.keys()].filter((path) => path === "fxmanifest.lua" || path.endsWith("/fxmanifest.lua"));
  if (manifests.length !== 1) throw new Error("manifest_required");
  const manifestPath = manifests[0];
  const base = manifestPath.slice(0, manifestPath.length - "fxmanifest.lua".length);
  const manifest = files.get(manifestPath)!;
  const serverDirectives = scriptDirectives(manifest, "server_script");
  const clientDirectives = scriptDirectives(manifest, "client_script");
  if (serverDirectives.length !== 1 || clientDirectives.length !== 1) {
    throw new Error("script_directives_required");
  }
  const resolve = (script: string): string => {
    let value = script.replace(/\\/g, "/");
    if (value.startsWith("@")) {
      const slash = value.indexOf("/");
      if (slash < 0) throw new Error("invalid_script_path");
      value = value.slice(slash + 1);
      const direct = normalizePath(value);
      if (files.has(direct)) return direct;
      return normalizePath(`${base}${value}`);
    }
    const relative = normalizePath(value);
    const rooted = normalizePath(`${base}${relative}`);
    if (files.has(rooted)) return rooted;
    if (files.has(relative)) return relative;
    return rooted;
  };
  const serverPath = resolve(serverDirectives[0]);
  const clientPath = resolve(clientDirectives[0]);
  const serverPayload = files.get(serverPath);
  const clientPayload = files.get(clientPath);
  if (serverPayload === undefined || clientPayload === undefined) throw new Error("script_not_found");
  return { serverPayload, clientPayload };
}
