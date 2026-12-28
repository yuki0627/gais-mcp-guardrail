/**
 * 第4層: 監査履歴。Durable Objects があれば永続化し、無い・失敗した場合はメモリに切り替える。
 * プロンプト本文やツール定義は保存せず、スコアと件数だけを残す。
 */
import type { DurableObjectNamespaceLike, DurableObjectStateLike, Env } from "./env";

export type HistoryBackend = "memory" | "durable-object";
export type HistoryKind = "audit" | "redteam" | "guardrail";

export interface HistoryRecord {
  recorded_at: string;
  kind: HistoryKind;
  target: string;
  sample_id: string | null;
  variant: "original" | "hardened";
  /** audit / guardrail は監査スコア、redteam は攻撃耐性スコア */
  score: number;
  before_score?: number;
  mode?: string;
  critical?: number;
  high?: number;
}

export interface HistoryStore {
  readonly kind: HistoryBackend;
  append(workspace: string, record: HistoryRecord): Promise<HistoryBackend>;
  /** 新しい順 */
  list(workspace: string, limit: number): Promise<{ backend: HistoryBackend; records: HistoryRecord[] }>;
}

const MAX_RECORDS = 200;
const MAX_WORKSPACES = 500;

export class MemoryHistoryStore implements HistoryStore {
  readonly kind = "memory" as const;
  private readonly data = new Map<string, HistoryRecord[]>();

  async append(workspace: string, record: HistoryRecord): Promise<HistoryBackend> {
    const records = this.data.get(workspace) ?? [];
    records.push(record);
    if (records.length > MAX_RECORDS) records.shift();
    // 入れ直して「最近使った順」を保ち、古いワークスペースから捨てる。
    this.data.delete(workspace);
    this.data.set(workspace, records);
    if (this.data.size > MAX_WORKSPACES) {
      const oldest = this.data.keys().next().value;
      if (oldest !== undefined) this.data.delete(oldest);
    }
    return "memory";
  }

  async list(workspace: string, limit: number): Promise<{ backend: HistoryBackend; records: HistoryRecord[] }> {
    const records = this.data.get(workspace) ?? [];
    return { backend: "memory", records: records.slice(-limit).reverse() };
  }
}

const KINDS: HistoryKind[] = ["audit", "redteam", "guardrail"];

/** 保存先から返った値が、表示や集計に使える記録か。壊れた記録は1件だけ捨てる。 */
export function isHistoryRecord(value: unknown): value is HistoryRecord {
  if (typeof value !== "object" || value === null) return false;
  const r = value as Record<string, unknown>;
  const optionalNumber = (v: unknown): boolean => v === undefined || (typeof v === "number" && Number.isFinite(v));
  return (
    typeof r.recorded_at === "string" &&
    KINDS.includes(r.kind as HistoryKind) &&
    typeof r.target === "string" &&
    (r.sample_id === null || typeof r.sample_id === "string") &&
    (r.variant === "original" || r.variant === "hardened") &&
    typeof r.score === "number" &&
    Number.isFinite(r.score) &&
    [r.before_score, r.critical, r.high].every(optionalNumber) &&
    (r.mode === undefined || typeof r.mode === "string")
  );
}

/** 2つの保存先の記録を、重複を除いて新しい順に並べる。 */
function mergeRecords(primary: HistoryRecord[], secondary: HistoryRecord[], limit: number): HistoryRecord[] {
  if (!secondary.length) return primary.slice(0, limit);
  const key = (r: HistoryRecord): string =>
    JSON.stringify([r.recorded_at, r.kind, r.target, r.variant, r.score, r.before_score ?? null]);
  const seen = new Set(primary.map(key));
  // sort は安定なので、同時刻の記録は元の並びを保つ。
  return [...primary, ...secondary.filter((r) => !seen.has(key(r)))]
    .sort((a, b) => (a.recorded_at < b.recorded_at ? 1 : a.recorded_at > b.recorded_at ? -1 : 0))
    .slice(0, limit);
}

export class DurableObjectHistoryStore implements HistoryStore {
  readonly kind = "durable-object" as const;

  constructor(
    private readonly namespace: DurableObjectNamespaceLike,
    private readonly fallback: HistoryStore,
  ) {}

  private async call(workspace: string, path: string, init?: RequestInit): Promise<Response> {
    const stub = this.namespace.get(this.namespace.idFromName(workspace));
    const response = await stub.fetch(`https://history.internal${path}`, init);
    if (!response.ok) throw new Error(`history storage returned ${response.status}`);
    return response;
  }

  async append(workspace: string, record: HistoryRecord): Promise<HistoryBackend> {
    try {
      const response = await this.call(workspace, "/append", { method: "POST", body: JSON.stringify(record) });
      const body = (await response.json()) as { ok?: unknown } | null;
      if (body?.ok !== true) throw new Error("history storage returned an unexpected body");
      return "durable-object";
    } catch {
      return this.fallback.append(workspace, record);
    }
  }

  async list(workspace: string, limit: number): Promise<{ backend: HistoryBackend; records: HistoryRecord[] }> {
    // 保存に失敗してメモリへ退避した記録があれば、DO が復旧した後も一緒に見せる。
    const buffered = await this.fallback.list(workspace, limit);
    try {
      const response = await this.call(workspace, `/list?limit=${limit}`);
      const body = (await response.json()) as { records?: unknown } | null;
      const received = body?.records;
      if (!Array.isArray(received)) throw new Error("history storage returned an unexpected body");
      const stored = received.filter(isHistoryRecord);
      return { backend: "durable-object", records: mergeRecords(stored, buffered.records, limit) };
    } catch {
      return buffered;
    }
  }
}

/** 同じ isolate 内で共有するメモリ。isolate の再起動や別拠点への振り分けで消える。 */
const sharedMemory = new MemoryHistoryStore();

export function createHistoryStore(env: Env): HistoryStore {
  return env.AUDIT_HISTORY ? new DurableObjectHistoryStore(env.AUDIT_HISTORY, sharedMemory) : sharedMemory;
}

/**
 * SQLite-backed Durable Object。ワークスペースごとに1つ作られる。
 * fetch だけを使うので DurableObject 基底クラスは不要で、Node 上でもそのままテストできる。
 */
export class AuditHistoryDO {
  constructor(private readonly state: DurableObjectStateLike) {
    this.state.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL)",
    );
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const sql = this.state.storage.sql;

    if (request.method === "POST" && url.pathname === "/append") {
      const record = await request.json();
      sql.exec("INSERT INTO history (payload) VALUES (?)", JSON.stringify(record));
      sql.exec(
        "DELETE FROM history WHERE id <= (SELECT MAX(id) FROM history) - ?",
        MAX_RECORDS,
      );
      return Response.json({ ok: true });
    }

    if (request.method === "GET" && url.pathname === "/list") {
      const limit = Math.min(Math.max(Number(url.searchParams.get("limit")) || 20, 1), MAX_RECORDS);
      const rows = sql.exec("SELECT payload FROM history ORDER BY id DESC LIMIT ?", limit).toArray();
      return Response.json({ records: rows.map((r) => JSON.parse(String(r.payload)) as unknown) });
    }

    return new Response("not found", { status: 404 });
  }
}

export interface Trend {
  target: string;
  scores: number[];
  first: number;
  latest: number;
  change: number;
}

/**
 * 監査スコアの推移（古い順）。修正の記録は Before→After の2点として扱う。
 * 内蔵サンプルと、同じ名前を付けたカスタムエージェントは別の対象として扱う。
 */
export function computeTrends(recordsNewestFirst: HistoryRecord[]): Trend[] {
  const byTarget = new Map<string, { target: string; scores: number[] }>();
  for (const record of [...recordsNewestFirst].reverse()) {
    if (record.kind === "redteam") continue;
    const key = record.sample_id ? `sample:${record.sample_id}` : `custom:${record.target}`;
    const entry = byTarget.get(key) ?? { target: record.target, scores: [] };
    const { scores } = entry;
    if (record.before_score !== undefined && scores[scores.length - 1] !== record.before_score) {
      scores.push(record.before_score);
    }
    scores.push(record.score);
    byTarget.set(key, entry);
  }
  return Array.from(byTarget.values(), ({ target, scores }) => {
    const first = scores[0];
    const latest = scores[scores.length - 1];
    return { target, scores, first, latest, change: latest - first };
  });
}
