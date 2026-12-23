import { createApp } from "./app.ts";
import { SqliteStore } from "./adapters/sqlite.ts";
import type { Env } from "./types.ts";

const env = process.env as Env;
const store = new SqliteStore(env.STORE_PATH ?? "auth.db");
const app = createApp(env, store);
const port = Number(env.PORT ?? "8787");

Bun.serve({
  port,
  fetch: app.fetch
});

console.log(`Auth service listening on http://localhost:${port}`);
