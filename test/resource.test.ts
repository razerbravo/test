import { expect, test } from "bun:test";
import { strToU8, zipSync } from "fflate";
import { parseResourceZip } from "../src/resource.ts";

function archive(files: Record<string, string>): ArrayBuffer {
  const zipped = zipSync(Object.fromEntries(Object.entries(files).map(([path, content]) => [path, strToU8(content)])));
  const copy = new Uint8Array(zipped.length);
  copy.set(zipped);
  return copy.buffer;
}

test("parses a resource ZIP with root manifest and scripts", () => {
  const buffer = archive({
    "fxmanifest.lua": "fx_version 'cerulean'\nserver_script 'server/main.js'\nclient_script 'client.lua'",
    "server/main.js": "globalThis.__server = true;",
    "client.lua": "print('client')"
  });
  expect(parseResourceZip(buffer)).toEqual({
    serverPayload: "globalThis.__server = true;",
    clientPayload: "print('client')"
  });
});

test("parses a nested resource ZIP with resource-prefixed script paths", () => {
  const buffer = archive({
    "demo/fxmanifest.lua": "fx_version 'cerulean'\nserver_script '@demo/server/main.js'\nclient_script '@demo/client.lua'",
    "demo/server/main.js": "globalThis.__nestedServer = true;",
    "demo/client.lua": "print('nested client')"
  });
  expect(parseResourceZip(buffer)).toEqual({
    serverPayload: "globalThis.__nestedServer = true;",
    clientPayload: "print('nested client')"
  });
});

test("rejects archives without the required script directives", () => {
  const buffer = archive({ "fxmanifest.lua": "fx_version 'cerulean'" });
  expect(() => parseResourceZip(buffer)).toThrow("script_directives_required");
});
