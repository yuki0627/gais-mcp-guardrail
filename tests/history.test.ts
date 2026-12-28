import { describe, expect, it } from "vitest";
import type { DurableObjectNamespaceLike, SqlStorageLike } from "../src/env";
import {
  AuditHistoryDO,
  DurableObjectHistoryStore,
  type HistoryRecord,
  MemoryHistoryStore,
  computeTrends,
} from "../src/history";

const entry = (score: number, extra: Partial<HistoryRecord> = {}): HistoryRecord => ({
  recorded_at: "2026-01-01T00:00:00.000Z",
  kind: "audit",
  target: "A",
  sample_id: null,
  variant: "original",
  score,
  ...extra,
});

/** Node 標準の SQLite を使い、Durable Object の SQL を実際に実行する。 */
function sqliteStorage(): SqlStorageLike {
  const { process } = globalThis as unknown as {
    process: { getBuiltinModule(id: string): { DatabaseSync: new (path: string) => SqliteDb } };
  };
  interface SqliteDb {
    prepare(sql: string): { all(...params: unknown[]): Record<string, unknown>[] };
  }
  const db = new (process.getBuiltinModule("node:sqlite").DatabaseSync)(":memory:");
  return {
    exec(query, ...bindings) {
      const rows = db.prepare(query).all(...bindings);
      return { toArray: () => rows };
    },
  };
}

function namespace(): DurableObjectNamespaceLike {
  const objects = new Map<string, AuditHistoryDO>();
  return {
    idFromName: (name) => name,
    get: (id) => ({
      fetch: async (input, init) => {
        const name = String(id);
        const object = objects.get(name) ?? new AuditHistoryDO({ storage: { sql: sqliteStorage() } });
        objects.set(name, object);
        return object.fetch(new Request(input, init));
      },
    }),
  };
}

describe("メモリアダプタ", () => {
  it("新しい順に返し、ワークスペースを分け、件数を制限する", async () => {
    const store = new MemoryHistoryStore();
    for (let i = 1; i <= 205; i++) await store.append("w1", entry(i));
    await store.append("w2", entry(1));
    expect((await store.list("w1", 3)).records.map((r) => r.score)).toEqual([205, 204, 203]);
    expect((await store.list("w1", 1000)).records).toHaveLength(200);
    expect((await store.list("w2", 10)).records).toHaveLength(1);
    expect((await store.list("none", 10)).records).toEqual([]);
  });
});

describe("Durable Object アダプタ", () => {
  it("SQLite に保存し、新しい順に返し、古い記録を消す", async () => {
    const store = new DurableObjectHistoryStore(namespace(), new MemoryHistoryStore());
    for (let i = 1; i <= 203; i++) expect(await store.append("w1", entry(i))).toBe("durable-object");
    const result = await store.list("w1", 200);
    expect(result.backend).toBe("durable-object");
    expect(result.records).toHaveLength(200);
    expect(result.records[0].score).toBe(203);
    expect((await store.list("w2", 10)).records).toEqual([]);
  });

  it("失敗したらメモリに切り替える", async () => {
    const broken: DurableObjectNamespaceLike = {
      idFromName: (name) => name,
      get: () => ({ fetch: async () => new Response("error", { status: 500 }) }),
    };
    const store = new DurableObjectHistoryStore(broken, new MemoryHistoryStore());
    expect(await store.append("w", entry(50))).toBe("memory");
    expect(await store.list("w", 10)).toMatchObject({ backend: "memory", records: [{ score: 50 }] });
  });

  it("途中だけ失敗しても、メモリに退避した記録と合わせて新しい順に返す", async () => {
    const healthy = namespace();
    let failing = false;
    const flaky: DurableObjectNamespaceLike = {
      idFromName: healthy.idFromName,
      get: (id) => ({
        fetch: async (input, init) =>
          failing ? new Response("error", { status: 500 }) : healthy.get(id).fetch(input, init),
      }),
    };
    const store = new DurableObjectHistoryStore(flaky, new MemoryHistoryStore());
    const at = (second: number) => ({ recorded_at: `2026-01-01T00:00:0${second}.000Z` });
    expect(await store.append("w", entry(1, at(1)))).toBe("durable-object");
    failing = true;
    expect(await store.append("w", entry(2, at(2)))).toBe("memory");
    failing = false;
    expect(await store.append("w", entry(3, at(3)))).toBe("durable-object");
    const { backend, records } = await store.list("w", 10);
    expect(backend).toBe("durable-object");
    expect(records.map((r) => r.score)).toEqual([3, 2, 1]);
    expect((await store.list("w", 2)).records.map((r) => r.score)).toEqual([3, 2]);
  });

  it("想定外の応答はメモリに切り替え、壊れた記録は捨てる", async () => {
    const responding = (body: unknown): DurableObjectNamespaceLike => ({
      idFromName: (name) => name,
      get: () => ({ fetch: async () => Response.json(body) }),
    });
    for (const body of [null, {}, { records: "x" }]) {
      const store = new DurableObjectHistoryStore(responding(body), new MemoryHistoryStore());
      expect(await store.append("w", entry(5))).toBe("memory");
      expect(await store.list("w", 10)).toMatchObject({ backend: "memory", records: [{ score: 5 }] });
    }
    const mixed = responding({ records: [entry(7), null, { score: "x" }, { ...entry(8), kind: "other" }] });
    const result = await new DurableObjectHistoryStore(mixed, new MemoryHistoryStore()).list("w", 10);
    expect(result.records.map((r) => r.score)).toEqual([7]);
  });
});

describe("スコア推移", () => {
  it("監査と修正だけを、対象ごとに古い順で並べる", () => {
    const newestFirst = [
      entry(100, { variant: "hardened" }),
      entry(100, { kind: "guardrail", before_score: 10 }),
      entry(20, { kind: "redteam" }),
      entry(10),
    ];
    expect(computeTrends(newestFirst)).toEqual([
      { target: "A", scores: [10, 100, 100], first: 10, latest: 100, change: 90 },
    ]);
  });

  it("サンプルと同じ名前を付けたカスタムエージェントは、別の推移にする", () => {
    expect(computeTrends([entry(50), entry(2, { sample_id: "s1" })])).toHaveLength(2);
  });
});
