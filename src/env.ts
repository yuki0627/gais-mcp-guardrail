/**
 * Workers バインディングの最小型定義。
 * どのバインディングも省略可能で、無い場合は安全なフォールバックで動作する。
 */

export const SERVER_NAME = "gais-guardrail-audit";
export const SERVER_VERSION = "1.0.0";
export const DEFAULT_AI_MODEL = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";

export interface AiBinding {
  run(model: string, inputs: Record<string, unknown>): Promise<unknown>;
}

export interface DurableObjectStubLike {
  fetch(input: string, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

export interface SqlStorageLike {
  exec(query: string, ...bindings: unknown[]): { toArray(): Record<string, unknown>[] };
}

export interface DurableObjectStateLike {
  storage: { sql: SqlStorageLike };
}

export interface Env {
  AI?: AiBinding;
  AI_MODEL?: string;
  AUDIT_HISTORY?: DurableObjectNamespaceLike;
  /** /mcp への接続を追加で許可する Origin（カンマ区切り）。例: https://app.example.com */
  ALLOWED_ORIGINS?: string;
}
