import type { D1Database, Store } from "../types.ts";

export class D1Store implements Store {
  constructor(private database: D1Database) {}

  async get<T>(key: string): Promise<T | null> {
    const result = await this.database.prepare("SELECT value FROM kv WHERE key = ?").bind(key).all<{ value: string }>();
    const row = result.results[0];
    return row === undefined ? null : JSON.parse(row.value) as T;
  }

  async set<T>(key: string, value: T): Promise<void> {
    await this.database.prepare("INSERT INTO kv (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at").bind(key, JSON.stringify(value), Date.now()).run();
  }

  async delete(key: string): Promise<void> {
    await this.database.prepare("DELETE FROM kv WHERE key = ?").bind(key).run();
  }

  async list<T>(prefix: string): Promise<T[]> {
    const result = await this.database.prepare("SELECT value FROM kv WHERE key LIKE ? ORDER BY key").bind(`${prefix}%`).all<{ value: string }>();
    return result.results.map((row) => JSON.parse(row.value) as T);
  }
}
