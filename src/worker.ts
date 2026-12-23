import { createApp } from "./app.ts";
import { D1Store } from "./adapters/d1.ts";
import type { Env } from "./types.ts";

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (env.DB === undefined) {
      return new Response(JSON.stringify({ error: { code: "database_not_configured", message: "D1 binding DB is required." } }), {
        status: 503,
        headers: { "content-type": "application/json; charset=utf-8" }
      });
    }
    return createApp(env, new D1Store(env.DB)).fetch(request);
  }
};
