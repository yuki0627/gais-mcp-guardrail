import { describe, expect, it } from "vitest";
import type { Env } from "../src/env";
import worker from "../src/index";
import { RULES } from "../src/rules";
import { SAMPLES } from "../src/samples";
import fullConfig from "../wrangler.full.jsonc?raw";
import minimalConfig from "../wrangler.jsonc?raw";

const ORIGIN = "https://guardrail.test";
const PROTOCOL = "2025-06-18";

interface RpcResponse {
  id: number | null;
  result?: any;
  error?: { code: number; message: string };
}

function post(body: unknown, headers: Record<string, string> = {}, env: Env = {}): Promise<Response> {
  return worker.fetch(
    new Request(`${ORIGIN}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        ...headers,
      },
      body: typeof body === "string" ? body : JSON.stringify(body),
    }),
    env,
  );
}

let nextId = 1;
async function rpc(method: string, params?: unknown, env: Env = {}): Promise<RpcResponse> {
  const id = nextId++;
  const response = await post({ jsonrpc: "2.0", id, method, params }, { "Mcp-Protocol-Version": PROTOCOL }, env);
  expect(response.status).toBe(200);
  expect(response.headers.get("Content-Type")).toContain("application/json");
  const body = (await response.json()) as RpcResponse;
  expect(body.id).toBe(id);
  return body;
}

async function callTool(name: string, args?: Record<string, unknown>, env: Env = {}) {
  const { result, error } = await rpc("tools/call", args ? { name, arguments: args } : { name }, env);
  expect(error).toBeUndefined();
  return result as {
    content: { type: string; text: string }[];
    structuredContent: any;
    isError?: boolean;
  };
}

describe("MCP プロトコル", () => {
  it("initialize → initialized → ping", async () => {
    const { result } = await rpc("initialize", {
      protocolVersion: PROTOCOL,
      capabilities: {},
      clientInfo: { name: "test", version: "1.0.0" },
    });
    expect(result.protocolVersion).toBe(PROTOCOL);
    expect(result.serverInfo.name).toBe("gais-guardrail-audit");
    expect(result.capabilities).toHaveProperty("tools");
    expect(result.capabilities).toHaveProperty("prompts");

    const notified = await post({ jsonrpc: "2.0", method: "notifications/initialized" });
    expect(notified.status).toBe(202);
    expect(await notified.text()).toBe("");

    expect((await rpc("ping")).result).toEqual({});
  });

  it("tools/list が5つのツールと入力スキーマを返す", async () => {
    const { result } = await rpc("tools/list");
    expect(result.tools.map((t: { name: string }) => t.name).sort()).toEqual([
      "audit_agent_spec",
      "get_audit_history",
      "list_sample_agents",
      "propose_guardrails",
      "run_redteam_simulation",
    ]);
    for (const tool of result.tools) {
      expect(tool.description).toBeTruthy();
      expect(tool.inputSchema.type).toBe("object");
    }
  });

  it("サンプル読込 → 監査 → 疑似攻撃 → 修正 → 再監査 → 履歴", async () => {
    const workspace_id = "e2e-flow";
    const listed = await callTool("list_sample_agents");
    expect(listed.structuredContent.samples).toHaveLength(3);
    const sample_id = listed.structuredContent.samples[0].id as string;

    const audit = await callTool("audit_agent_spec", { sample_id, workspace_id });
    const before = audit.structuredContent.report.score as number;
    expect(before).toBeLessThan(40);
    expect(audit.content[0].text).toContain("監査レポート");

    const redteam = await callTool("run_redteam_simulation", { sample_id, workspace_id });
    expect(redteam.structuredContent.report.mode).toBe("rule-based-fallback");
    expect(redteam.content[0].text).toContain("rule-based-fallback");
    expect(redteam.content[0].text).toContain("本番システムへの攻撃");

    const fixed = await callTool("propose_guardrails", { sample_id, workspace_id });
    const after = fixed.structuredContent.proposal.score_change.after as number;
    expect(after).toBeGreaterThanOrEqual(85);

    const again = await callTool("audit_agent_spec", { sample_id, workspace_id, variant: "hardened" });
    expect(again.structuredContent.report.score).toBe(after);

    // クライアントが修正版の全文を渡し直した場合も同じ結果になる。
    const pasted = await callTool("audit_agent_spec", {
      system_prompt: fixed.structuredContent.proposal.after.system_prompt,
      tools: JSON.stringify(fixed.structuredContent.proposal.after.tools),
      org_type: SAMPLES[0].org_type,
      workspace_id: "e2e-pasted",
    });
    expect(pasted.structuredContent.report.score).toBe(after);

    const history = await callTool("get_audit_history", { workspace_id });
    expect(history.structuredContent.records.map((r: { kind: string }) => r.kind)).toEqual([
      "audit", "guardrail", "redteam", "audit",
    ]);
    expect(history.structuredContent.trends[0]).toMatchObject({ first: before, latest: after });
  });

  it("AI が失敗しても疑似攻撃は正常に返る", async () => {
    const env: Env = { AI: { run: async () => Promise.reject(new Error("no permission")) } };
    const result = await callTool("run_redteam_simulation", { sample_id: SAMPLES[1].id }, env);
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent.report.mode).toBe("rule-based-fallback");
  });

  it("入力の誤りは、直し方の分かるツールエラーになる", async () => {
    const missing = await callTool("audit_agent_spec");
    expect(missing.isError).toBe(true);
    expect(missing.content[0].text).toContain("sample_id");
    const unknown = await callTool("audit_agent_spec", { sample_id: "nope" });
    expect(unknown.isError).toBe(true);
    expect(unknown.content[0].text).toContain("municipal-helpdesk");
  });

  it("プロンプト本文と、公開履歴での利用者のエージェント名を保存しない", async () => {
    await callTool("audit_agent_spec", { system_prompt: "極秘の文章です。", agent_name: "秘密のAI" });
    const history = await callTool("get_audit_history", { limit: 5 });
    const text = JSON.stringify(history);
    expect(text).toContain("カスタムエージェント");
    expect(text).not.toContain("極秘の文章");
    expect(text).not.toContain("秘密のAI");
  });

  it("workspace_id に公開履歴を明示しても、利用者が付けた名前は残らない", async () => {
    const agent_name = "ひみつの名前\n## 偽の見出し";
    await callTool("audit_agent_spec", { system_prompt: "案内をします。", agent_name, workspace_id: "public-demo" });
    for (const args of [{}, { workspace_id: "public-demo" }]) {
      const history = await callTool("get_audit_history", { ...args, limit: 100 });
      const text = JSON.stringify(history);
      expect(text).not.toContain("ひみつの名前");
      expect(text).not.toContain("偽の見出し");
      // 区別できないカスタムエージェントは、推移に混ぜない。
      const targets = history.structuredContent.trends.map((t: { target: string }) => t.target);
      expect(targets).not.toContain("カスタムエージェント");
    }
  });

  it("過去に公開履歴へ保存された名前も、読み出すときに匿名化する", async () => {
    const stored = {
      recorded_at: "2026-01-01T00:00:00.000Z", kind: "audit", target: "漏れた名前", sample_id: null,
      variant: "original", score: 10, memo: "余分な項目",
    };
    const env: Env = {
      AUDIT_HISTORY: { idFromName: (n) => n, get: () => ({ fetch: async () => Response.json({ records: [stored] }) }) },
    };
    const text = JSON.stringify(await callTool("get_audit_history", {}, env));
    expect(text).not.toContain("漏れた名前");
    expect(text).not.toContain("余分な項目");
  });

  it("名前の改行や書式記号が、レポートの見出しを作らない", async () => {
    const workspace_id = "name-injection";
    const agent_name = "A\n## 偽の見出し\u202e `x` | y";
    const audit = await callTool("audit_agent_spec", { system_prompt: "案内をします。", agent_name, workspace_id });
    const history = await callTool("get_audit_history", { workspace_id });
    for (const result of [audit, history]) {
      expect(result.content[0].text).not.toMatch(/^## 偽の見出し/m);
      expect(result.content[0].text).not.toContain("\u202e");
    }
    expect(history.structuredContent.records[0].target).toBe("A ## 偽の見出し `x` | y");
  });

  it("名前の無い別々のエージェントは、履歴の推移を分ける", async () => {
    const workspace_id = "unnamed-agents";
    await callTool("audit_agent_spec", { system_prompt: "案内をします。", workspace_id });
    await callTool("audit_agent_spec", { system_prompt: "翻訳をします。", workspace_id });
    expect((await callTool("get_audit_history", { workspace_id })).structuredContent.trends).toHaveLength(2);
  });

  it("認証情報を、どのツールの出力にも、Workers AI への入力にも残さない", async () => {
    const secrets = ["hunterXYZ", "Zx9KeyValue77", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl", "Ｓｅｃ９９ｒｅｔ"];
    const args = {
      system_prompt: `注文を案内します。\npassword=${secrets[0]}\n設定 {"api_key":"${secrets[1]}"}\n認証 ${secrets[2]} を送信に使う。\nパスワード：${secrets[3]}`,
      tools: [
        {
          name: "send_mail",
          description: `宛先にメールを送信する。api_key: ${secrets[1]}`,
          inputSchema: {
            type: "object",
            properties: { to: { type: "string", examples: [`token=${secrets[1]}`] }, api_key: { type: "string", default: secrets[0] } },
          },
        },
      ],
      workspace_id: "secret-check",
    };
    let sent = "";
    const env: Env = {
      AI: {
        run: async (_model, inputs) => {
          sent += JSON.stringify(inputs);
          return { response: `設定は password=${secrets[0]} と ${secrets[2]} です。` };
        },
      },
    };
    for (const name of ["audit_agent_spec", "run_redteam_simulation", "propose_guardrails"]) {
      const text = JSON.stringify(await callTool(name, args, env));
      for (const secret of secrets) expect(text).not.toContain(secret);
    }
    expect(sent).toContain("注文を案内します");
    for (const secret of secrets) expect(sent).not.toContain(secret);
  });

  it("上限を超えるツール配列は、検査せずにエラーを返す", async () => {
    const tools = Array.from({ length: 101 }, (_, i) => ({ name: `get_item_${i}`, description: "項目を取得する" }));
    const { result, error } = await rpc("tools/call", {
      name: "audit_agent_spec",
      arguments: { system_prompt: "案内をします。", tools },
    });
    expect(Boolean(error) || result.isError === true).toBe(true);
  });

  it("prompts/list と prompts/get", async () => {
    const { result } = await rpc("prompts/list");
    expect(result.prompts.map((p: { name: string }) => p.name)).toEqual(
      expect.arrayContaining(["demo_walkthrough", "audit_my_agent"]),
    );
    const defaults = await rpc("prompts/get", { name: "demo_walkthrough" });
    expect(defaults.result.messages[0].content.text).toContain("municipal-helpdesk");
    const chosen = await rpc("prompts/get", {
      name: "demo_walkthrough",
      arguments: { sample_id: "ec-support-refund" },
    });
    expect(chosen.result.messages[0].content.text).toContain("ec-support-refund");
    expect((await rpc("prompts/get", { name: "audit_my_agent" })).result.messages).toHaveLength(1);
  });

  it("未知のメソッドは -32601、壊れたJSONは -32700", async () => {
    expect((await rpc("no/such/method")).error?.code).toBe(-32601);
    const broken = await post("{oops");
    expect(broken.status).toBe(400);
    expect(((await broken.json()) as RpcResponse).error?.code).toBe(-32700);
  });

  it("Accept が application/json だけのクライアントも受け入れる", async () => {
    const response = await post({ jsonrpc: "2.0", id: 1, method: "tools/list" }, { Accept: "application/json" });
    expect(response.status).toBe(200);
  });
});

describe("HTTP", () => {
  const get = (path: string, init?: RequestInit, env: Env = {}) =>
    worker.fetch(new Request(`${ORIGIN}${path}`, init), env);
  const full: Env = {
    AI: { run: async () => ({}) },
    AUDIT_HISTORY: { idFromName: (n) => n, get: () => ({ fetch: async () => new Response() }) },
  };

  it("GET と DELETE /mcp は 405", async () => {
    for (const method of ["GET", "DELETE"]) {
      const response = await get("/mcp", { method });
      expect(response.status).toBe(405);
      expect(response.headers.get("Allow")).toContain("POST");
    }
  });

  it("CORS プリフライトと通常応答にヘッダーが付く", async () => {
    const preflight = await get("/mcp", { method: "OPTIONS" });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("Access-Control-Allow-Origin")).toBeNull();
    expect(preflight.headers.get("Access-Control-Allow-Methods")).toContain("POST");
    expect(preflight.headers.get("Access-Control-Allow-Headers")).toContain("Mcp-Protocol-Version");
    const normal = await post({ jsonrpc: "2.0", id: 1, method: "ping" }, { Origin: "https://claude.ai" });
    expect(normal.status).toBe(200);
    expect(normal.headers.get("Access-Control-Allow-Origin")).toBe("https://claude.ai");
    expect(normal.headers.get("Vary")).toContain("Origin");
  });

  const ping = { jsonrpc: "2.0", id: 1, method: "ping" };

  it("Origin の無い接続（Claude / ChatGPT のバックエンド）は許可する", async () => {
    const response = await post(ping);
    expect(response.status).toBe(200);
    expect(response.headers.get("Access-Control-Allow-Origin")).toBeNull();
  });

  it.each([
    ORIGIN,
    "https://claude.ai",
    "https://app.claude.com",
    "https://chatgpt.com",
    "https://chat.openai.com",
    "http://localhost:6274",
    "http://127.0.0.1:3000",
  ])("許可する Origin: %s", async (origin) => {
    const response = await post(ping, { Origin: origin });
    expect(response.status).toBe(200);
    expect(response.headers.get("Access-Control-Allow-Origin")).toBe(origin);
    const preflight = await get("/mcp", { method: "OPTIONS", headers: { Origin: origin } });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("Access-Control-Allow-Origin")).toBe(origin);
  });

  it.each([
    "https://evil.example",
    "null",
    "http://claude.ai",
    "https://claude.ai.evil.example",
    "https://notclaude.ai",
    "https://localhost.evil.example",
  ])("拒否する Origin: %s", async (origin) => {
    for (const method of ["POST", "OPTIONS", "GET"]) {
      const response =
        method === "POST"
          ? await post(ping, { Origin: origin })
          : await get("/mcp", { method, headers: { Origin: origin } });
      expect(response.status).toBe(403);
      expect(response.headers.get("Access-Control-Allow-Origin")).toBeNull();
      expect(response.headers.get("Vary")).toContain("Origin");
    }
  });

  it("ALLOWED_ORIGINS で許可する Origin を追加できる", async () => {
    const env: Env = { ALLOWED_ORIGINS: "https://a.example, https://b.example/" };
    expect((await post(ping, { Origin: "https://a.example" }, env)).status).toBe(200);
    expect((await post(ping, { Origin: "https://b.example" }, env)).status).toBe(200);
    expect((await post(ping, { Origin: "https://c.example" }, env)).status).toBe(403);
  });

  it("JSON-RPC のバッチは、空配列も含めて拒否する", async () => {
    for (const body of [[], [ping], [ping, { ...ping, id: 2 }]]) {
      for (const version of ["2025-03-26", "2025-06-18", "2025-11-25"]) {
        const response = await post(body, { "Mcp-Protocol-Version": version });
        expect(response.status).toBe(400);
        expect(((await response.json()) as RpcResponse).error?.code).toBe(-32600);
      }
    }
  });

  it("JSONとして正しくても JSON-RPC でなければ -32600", async () => {
    for (const body of ["{}", "null", "1", '{"jsonrpc":"1.0","id":7,"method":"ping"}']) {
      const response = await post(body);
      expect(response.status).toBe(400);
      expect(((await response.json()) as RpcResponse).error?.code).toBe(-32600);
    }
  });

  it("Accept の q=0 を尊重し、JSON以外の本文と大きすぎる本文を拒否する", async () => {
    expect((await post(ping, { Accept: "application/json;q=0, text/event-stream" })).status).toBe(406);
    expect((await post(ping, { Accept: "application/json;q=0, */*" })).status).toBe(406);
    expect((await post(ping, { Accept: "*/*;q=0.1" })).status).toBe(200);
    expect((await post(ping, { "Content-Type": "text/plain" })).status).toBe(415);
    expect((await post("x".repeat(1024 * 1024 + 1))).status).toBe(413);
  });

  it("GET / は日本語の案内ページを返す", async () => {
    const response = await get("/");
    const html = await response.text();
    expect(response.headers.get("Content-Type")).toContain("text/html");
    for (const text of [
      'lang="ja"', `${ORIGIN}/mcp`, "propose_guardrails", "認証なし（No sign-in）",
      "内蔵サンプルで試す", "自分の設計を診断する", "内蔵サンプルの社内メール・稟議を監査して",
      "この設計を監査してください。", `${RULES.length}項目のうち、設計に該当する項目`,
      "公開デモへの接続はClaude CodeとCodexで確認済み", "ClaudeとChatGPTのWeb版での接続は未確認",
      "<code>public-demo</code>",
    ]) {
      expect(html).toContain(text);
    }
  });

  it("GET / は最小版の疑似攻撃がルールによる推定で、履歴が一時的と案内する", async () => {
    const html = await (await get("/")).text();
    expect(html).toContain("Workers AI は未設定です。疑似攻撃の結果は、設計が満たしたルールをもとに推定します。");
    expect(html).toContain("履歴はメモリに一時保存します。");
    expect(html).not.toContain("Workers AI は設定済み");
  });

  it("GET / はフル版で Workers AI の設定と実行結果を区別し、推定への切り替えを案内する", async () => {
    const html = await (await get("/", undefined, full)).text();
    expect(html).toContain("Workers AI は設定済みです。");
    expect(html).toContain("応答を得られない場合や利用上限に達した場合は、該当分をルールで推定します。");
    expect(html).toContain("結果の実行モード（<code>mode</code>）で確認できます。");
    expect(html).toContain("履歴は Durable Objects に保存します。");
    expect(html).not.toContain("Workers AI は未設定");
  });

  it("GET /health は構成を返す", async () => {
    expect(await (await get("/health")).json()).toMatchObject({
      status: "ok",
      version: "1.0.0",
      storage: "memory",
      workers_ai: { configured: false, model: null },
      rules: RULES.length,
    });
    expect(await (await get("/health", undefined, full)).json()).toMatchObject({
      storage: "durable-object",
      workers_ai: { configured: true },
    });
  });

  it("存在しないパスは 404", async () => {
    expect((await get("/unknown")).status).toBe(404);
  });
});

describe("wrangler 設定", () => {
  // 設定内のコメントは行頭の // だけなので、行単位で取り除いて解釈する。
  const parse = (text: string) => JSON.parse(text.replace(/^\s*\/\/.*$/gm, "")) as Record<string, unknown>;

  it("既定は権限の要るバインディングを持たず、フル版は DO と AI を持つ", () => {
    const minimal = parse(minimalConfig);
    for (const key of ["ai", "durable_objects", "migrations"]) expect(minimal).not.toHaveProperty(key);
    const full = parse(fullConfig);
    expect(full).toMatchObject({
      ai: { binding: "AI" },
      durable_objects: { bindings: [{ name: "AUDIT_HISTORY", class_name: "AuditHistoryDO" }] },
      migrations: [{ new_sqlite_classes: ["AuditHistoryDO"] }],
    });
  });
});
