/** Cloudflare Workers エントリポイント。 */
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { JSONRPCMessageSchema } from "@modelcontextprotocol/sdk/types.js";
import { DEFAULT_AI_MODEL, type Env, SERVER_NAME, SERVER_VERSION } from "./env";
import { landingPage } from "./landing";
import { createMcpServer } from "./mcp";
import { type OriginCheck, checkOrigin } from "./origin";
import { RULES } from "./rules";

export { AuditHistoryDO } from "./history";

const MAX_BODY_BYTES = 1024 * 1024;

function corsHeaders(request: Request, check: OriginCheck): Record<string, string> {
  const vary = { Vary: "Origin, Access-Control-Request-Headers" };
  if (check.kind === "denied") return vary;
  const requested = request.headers.get("Access-Control-Request-Headers");
  return {
    ...vary,
    ...(check.kind === "allowed" ? { "Access-Control-Allow-Origin": check.origin } : {}),
    "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
    "Access-Control-Allow-Headers":
      requested && /^[A-Za-z0-9\-_, ]{1,1000}$/.test(requested)
        ? requested
        : "Content-Type, Accept, Authorization, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID",
    "Access-Control-Expose-Headers": "Mcp-Session-Id, Mcp-Protocol-Version",
    "Access-Control-Max-Age": "86400",
  };
}

function withHeaders(response: Response, extra: Record<string, string>): Response {
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(extra)) headers.set(key, value);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function rpcError(status: number, code: number, message: string, id: string | number | null = null): Response {
  return Response.json({ jsonrpc: "2.0", error: { code, message }, id }, { status });
}

/** クライアントが application/json の応答を受け取れるか。q=0 は「受け取らない」という指定。 */
function acceptsJson(accept: string | null): boolean {
  if (!accept?.trim()) return true;
  const quality = new Map<string, number>();
  for (const entry of accept.toLowerCase().split(",")) {
    const [type, ...params] = entry.split(";").map((part) => part.trim());
    const q = params.find((p) => /^q\s*=/.test(p));
    const value = q ? Number.parseFloat(q.replace(/^q\s*=\s*/, "")) : 1;
    quality.set(type, Number.isNaN(value) ? 1 : value);
  }
  // 具体的な指定ほど優先する。
  const q = quality.get("application/json") ?? quality.get("application/*") ?? quality.get("*/*") ?? 0;
  return q > 0;
}

/** 本文を上限まで読む。超えたら null。 */
async function readBody(request: Request, limit: number): Promise<string | null> {
  if (Number(request.headers.get("Content-Length")) > limit) return null;
  if (!request.body) return "";
  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  let size = 0;
  let text = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return text + decoder.decode();
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel();
      return null;
    }
    text += decoder.decode(value, { stream: true });
  }
}

async function handleMcp(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") {
    // ステートレス構成のため、GET の SSE 待ち受けと DELETE のセッション終了には対応しない（仕様どおり 405）。
    return withHeaders(rpcError(405, -32000, "Method not allowed. Use POST."), { Allow: "POST, OPTIONS" });
  }
  if (!acceptsJson(request.headers.get("Accept"))) {
    return rpcError(406, -32000, "Not Acceptable: Client must accept application/json");
  }
  if (!/^\s*application\/json\s*(;|$)/i.test(request.headers.get("Content-Type") ?? "")) {
    return rpcError(415, -32000, "Unsupported Media Type: Content-Type must be application/json");
  }

  const text = await readBody(request, MAX_BODY_BYTES);
  if (text === null) return rpcError(413, -32000, `Request body must not exceed ${MAX_BODY_BYTES} bytes`);
  let message: unknown;
  try {
    message = JSON.parse(text);
  } catch {
    return rpcError(400, -32700, "Parse error: Invalid JSON");
  }
  // バッチは MCP 2025-06-18 で廃止された。1回の要求で高コストな処理を多重に実行させないためにも拒否する。
  if (Array.isArray(message)) {
    return rpcError(400, -32600, "Invalid Request: JSON-RPC batching is not supported. Send one message per request.");
  }
  if (!JSONRPCMessageSchema.safeParse(message).success) {
    const id = (message as { id?: unknown } | null)?.id;
    const known = typeof id === "string" || typeof id === "number" ? id : null;
    return rpcError(400, -32600, "Invalid Request: Not a valid JSON-RPC 2.0 message", known);
  }

  const headers = new Headers(request.headers);
  // 応答は常に JSON。SDK は両方の指定を求めるため、JSON を受け取れるクライアントなら補う。
  headers.set("Accept", "application/json, text/event-stream");

  // ステートレス: 利用者間でデータが混ざらないよう、リクエストごとにサーバーと transport を作る。
  const server = createMcpServer(env);
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });
  await server.connect(transport);
  // 本文は読み終えているので、解析済みの内容を渡す。
  return transport.handleRequest(new Request(request.url, { method: "POST", headers }), { parsedBody: message });
}

function health(env: Env, origin: string): Response {
  return Response.json(
    {
      status: "ok",
      name: SERVER_NAME,
      version: SERVER_VERSION,
      mcp_endpoint: `${origin}/mcp`,
      storage: env.AUDIT_HISTORY ? "durable-object" : "memory",
      // configured は設定の有無だけを表す。実際に使えたかは、疑似攻撃の結果の mode で分かる。
      workers_ai: { configured: Boolean(env.AI), model: env.AI ? env.AI_MODEL || DEFAULT_AI_MODEL : null },
      redteam_mode: env.AI ? "workers-ai" : "rule-based-fallback",
      rules: RULES.length,
    },
    { headers: { "Cache-Control": "no-store" } },
  );
}

async function route(request: Request, env: Env, check: OriginCheck): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.length > 1 ? url.pathname.replace(/\/+$/, "") : url.pathname;

  if (path === "/mcp" && check.kind === "denied") return rpcError(403, -32000, "Forbidden: Origin not allowed");
  if (request.method === "OPTIONS") return new Response(null, { status: check.kind === "denied" ? 403 : 204 });
  if (path === "/mcp") return handleMcp(request, env);

  if (path === "/" || path === "/health") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return Response.json({ error: "method_not_allowed" }, { status: 405, headers: { Allow: "GET, HEAD, OPTIONS" } });
    }
    const response = path === "/" ? landingPage(url.origin, env) : health(env, url.origin);
    return request.method === "HEAD" ? new Response(null, response) : response;
  }
  return Response.json({ error: "not_found", hint: "MCP endpoint is /mcp" }, { status: 404 });
}

export default {
  async fetch(request: Request, bindings: Env): Promise<Response> {
    const env = bindings ?? {};
    const check = checkOrigin(request, env);
    let response: Response;
    try {
      response = await route(request, env, check);
    } catch (error) {
      console.error("request failed", error instanceof Error ? error.name : "unknown");
      response = rpcError(500, -32603, "Internal error");
    }
    return withHeaders(response, corsHeaders(request, check));
  },
};
