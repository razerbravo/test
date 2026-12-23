import { expect, test } from "bun:test";
import { SqliteStore } from "../src/adapters/sqlite.ts";
import { MemoryStore } from "../src/store.ts";
import type { Store } from "../src/types.ts";

async function exerciseStore(store: Store): Promise<void> {
  await store.set("product:one", { id: "one", value: 1 });
  await store.set("product:two", { id: "two", value: 2 });
  await store.set("license:one", { id: "one", status: "active" });
  expect(await store.get<{ id: string; value: number }>("product:one")).toEqual({ id: "one", value: 1 });
  expect(await store.list<{ id: string; value: number }>("product:")).toEqual([{ id: "one", value: 1 }, { id: "two", value: 2 }]);
  await store.delete("product:one");
  expect(await store.get("product:one")).toBeNull();
  expect(await store.list("product:")).toEqual([{ id: "two", value: 2 }]);
}

test("memory store persists values for the request lifetime", async () => {
  await exerciseStore(new MemoryStore());
});

test("SQLite store persists values", async () => {
  const store = new SqliteStore();
  try {
    await exerciseStore(store);
  } finally {
    store.close();
  }
});
