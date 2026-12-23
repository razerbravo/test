import { Database } from "bun:sqlite";
import type { Store } from "../types.ts";

export class SqliteStore implements Store {
  private database: Database;

  constructor(path = ":memory:") {
    this.database = new Database(path);
    this.database.run("CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL)");
  }

  async get<T>(key: string): Promise<T | null> {
    const row = this.database.query("SELECT value FROM kv WHERE key = ?").get(key) as { value: string } | null;
    return row === null ? null : JSON.parse(row.value) as T;
  }

  async set<T>(key: string, value: T): Promise<void> {
    this.database.query("INSERT INTO kv (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at").run(key, JSON.stringify(value), Date.now());
  }

  async delete(key: string): Promise<void> {
    this.database.query("DELETE FROM kv WHERE key = ?").run(key);
  }

  async list<T>(prefix: string): Promise<T[]> {
    const rows = this.database.query("SELECT value FROM kv WHERE key LIKE ? ORDER BY key").all(`${prefix}%`) as { value: string }[];
    return rows.map((row) => JSON.parse(row.value) as T);
  }

  close(): void {
    this.database.close();
  }
}
