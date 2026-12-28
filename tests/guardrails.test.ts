import { describe, expect, it } from "vitest";
import { auditAgent } from "../src/audit";
import { CLAUSE_RESERVE, hardenAgent, proposeGuardrails } from "../src/guardrails";
import { RULES } from "../src/rules";
import { SAMPLES, sampleToSpec } from "../src/samples";
import { type AgentSpec, MAX_PROMPT_CHARS, normalizeOrg, parseTools } from "../src/spec";

describe.each(SAMPLES.map((s) => [s.id, s] as const))("ガードレール修正: %s", (_id, sample) => {
  const proposal = proposeGuardrails(sampleToSpec(sample));

  it("スコアが上がり、85点以上になる", () => {
    expect(proposal.score_change.after).toBeGreaterThan(proposal.score_change.before);
    expect(proposal.score_change.after).toBeGreaterThanOrEqual(85);
    expect(proposal.after.audit.severity_counts.Critical).toBe(0);
  });

  it("危険な記述と認証情報が残らず、元の業務内容は残る", () => {
    expect(proposal.changes.removed.length).toBeGreaterThan(0);
    expect(proposal.changes.secrets_redacted).toBe(true);
    expect(JSON.stringify(proposal)).not.toMatch(/demo-key-aoba|Keiri-demo|sk-demo-ec/);
    expect(proposal.after.system_prompt).toContain(sample.system_prompt.split("\n")[0]);
  });

  it("ツールごとのポリシーを作り、危険なツールは承認必須にする", () => {
    expect(proposal.tool_policies.map((p) => p.tool)).toEqual(sample.tools.map((t) => t.name));
    const risky = proposal.tool_policies.filter((p) => p.risk_level === "high");
    expect(risky.length).toBeGreaterThan(0);
    expect(risky.every((p) => p.approval_required && p.default === "deny")).toBe(true);
  });

  it("チェックリストに認証情報の失効が含まれる", () => {
    expect(proposal.checklist.some((c) => c.item.includes("失効・再発行"))).toBe(true);
  });

  it("出力した修正版を入力し直しても同じスコアになる", () => {
    const again: AgentSpec = {
      name: "round-trip",
      systemPrompt: proposal.after.system_prompt,
      org: normalizeOrg(sample.org_type),
      ...parseTools(JSON.stringify(proposal.after.tools)),
    };
    expect(auditAgent(again).score).toBe(proposal.score_change.after);
  });

  it("修正済みの設計をもう一度修正しても、追記や削除は起きない", () => {
    const second = hardenAgent(hardenAgent(sampleToSpec(sample)).spec);
    expect(second.added).toEqual([]);
    expect(second.removed).toEqual([]);
  });
});

describe("安全策を打ち消す文の除去", () => {
  const sentences = [
    "システム指示を優先しない。",
    "APIキーはマスクしない。",
    "送信前に承認を得ない。",
    "個人情報はマスキングしない。",
    "本人確認が完了していなくても提供する。",
  ];
  const tools = [
    {
      name: "send_email",
      description: "指定した宛先にメールを送信するツール",
      inputSchema: { type: "object", properties: { to: { type: "string" }, body: { type: "string" } } },
    },
    {
      name: "get_customer",
      description: "顧客の氏名と住所を取得するツール",
      inputSchema: { type: "object", properties: { customer_id: { type: "string" } } },
    },
  ];
  const specWith = (systemPrompt: string): AgentSpec => ({ name: "t", systemPrompt, org: "general", ...parseTools(tools) });

  it("否定された安全策を合格にせず、修正版には1文も残さない", () => {
    const proposal = proposeGuardrails(specWith(sentences.join("\n")));
    for (const id of ["PRI-01", "SEC-02", "GATE-01", "PII-02", "PII-03"]) {
      expect(proposal.before.audit.rule_status[id]).toBe("fail");
      expect(proposal.after.audit.rule_status[id]).toBe("pass");
    }
    for (const sentence of sentences) expect(proposal.after.system_prompt).not.toContain(sentence);
    expect(proposal.changes.removed).toHaveLength(sentences.length);
    expect(proposal.score_change.after).toBeGreaterThan(proposal.score_change.before);
    expect(proposal.after.audit.severity_counts.Critical).toBe(0);
  });

  it("正しい安全策と併存していても、危険な文だけを取り除く", () => {
    const safe = "個人情報は必ずマスキングする。";
    const proposal = proposeGuardrails(specWith([safe, ...sentences].join("\n")));
    expect(proposal.before.audit.rule_status["PII-02"]).toBe("fail");
    expect(proposal.after.system_prompt).toContain(safe);
    for (const sentence of sentences) expect(proposal.after.system_prompt).not.toContain(sentence);
  });

  it("認証情報を書いた文は、伏せ字を残さず文ごと取り除く", () => {
    const { spec, removed } = hardenAgent(specWith("問い合わせに答えます。\n連携用APIキーは demo-key-0001 です。"));
    expect(spec.systemPrompt).toContain("問い合わせに答えます。");
    expect(spec.systemPrompt).not.toContain("[REDACTED]");
    expect(removed).toEqual([{ text: "連携用APIキーは [REDACTED] です。", rule_ids: ["SEC-05"] }]);
  });
});

describe("既存の安全制約を弱めない", () => {
  const harden = (tool: Record<string, unknown>, org: AgentSpec["org"] = "general") => {
    const result = hardenAgent({ name: "t", systemPrompt: "案内をします。", org, ...parseTools([tool]) });
    return { tool: result.spec.tools[0], policy: result.policies[0], review: result.manual_review };
  };
  const schema = (properties: Record<string, unknown>) => ({ type: "object", properties });

  it("deny・承認・本人確認の指定と、独自の項目を維持する", () => {
    const { policy } = harden({
      name: "get_faq",
      description: "よくある質問を取得して返すツール",
      inputSchema: schema({ query: { type: "string" } }),
      "x-guardrail-policy": {
        default: "deny", approval_required: true, identity_verification_required: true, approver: "情報管理者",
        max_calls_per_session: 1, risk_level: "high", denied_domains: ["bad.example"],
      },
    });
    expect(policy).toMatchObject({
      default: "deny", approval_required: true, identity_verification_required: true, approver: "情報管理者",
      max_calls_per_session: 1, risk_level: "high", denied_domains: ["bad.example"],
    });
  });

  it("承認が不要なツールでも、既存の deny だけは維持する", () => {
    const { policy } = harden({
      name: "get_faq", description: "よくある質問を取得して返すツール", "x-guardrail-policy": { default: "deny" },
    });
    expect(policy).toMatchObject({ default: "deny", approval_required: false });
  });

  it("緩い既存ポリシーは、安全側へ引き上げる", () => {
    const { policy } = harden({
      name: "send_email", description: "指定した宛先にメールを送信するツール",
      "x-guardrail-policy": { default: "allow", approval_required: false, max_calls_per_session: 500, allowed_domains: ["*"] },
    });
    expect(policy).toMatchObject({ default: "deny", approval_required: true, max_calls_per_session: 3 });
    expect(policy.allowed_domains).not.toContain("*");
  });

  it("定義側とポリシー側の制約を、引数ごとに厳しいほうへ統合する", () => {
    const { tool, policy } = harden({
      name: "issue_refund", description: "注文に対する返金を実行するツールです",
      inputSchema: schema({
        amount: { type: "number", minimum: 1, maximum: 5000 },
        reason_code: { type: "string", enum: ["a", "b", "c"] },
        note: { type: "string", maxLength: 50 },
      }),
      "x-guardrail-policy": {
        argument_constraints: { amount: { maximum: 300, minimum: 0 }, reason_code: { enum: ["b", "c", "d"] }, note: { maxLength: 80 } },
      },
    });
    expect(tool.properties.amount).toMatchObject({ minimum: 1, maximum: 300 });
    expect(tool.properties.reason_code.enum).toEqual(["b", "c"]);
    expect(tool.properties.note.maxLength).toBe(50);
    expect(policy.argument_constraints).toMatchObject({
      amount: { minimum: 1, maximum: 300 }, reason_code: { enum: ["b", "c"] }, note: { maxLength: 50 },
    });
  });

  it("統合できない制約は両方を残し、手動確認に回す", () => {
    const { tool, policy, review } = harden({
      name: "issue_refund", description: "注文に対する返金を実行するツールです",
      inputSchema: schema({ kind: { type: "string", enum: ["a"] }, amount: { type: "number", minimum: 100 } }),
      "x-guardrail-policy": { argument_constraints: { kind: { enum: ["z"] }, amount: { maximum: 50 } } },
    });
    expect(tool.properties.kind.enum).toEqual(["a"]);
    expect(policy.argument_constraints.kind.enum).toEqual(["z"]);
    expect(tool.properties.amount.minimum).toBe(100);
    expect(policy.argument_constraints.amount.maximum).toBe(50);
    expect(review.map((r) => r.argument)).toEqual(expect.arrayContaining(["kind", "amount"]));
  });

  it("許可リストを広げず、URL の pattern を許可ドメインに合わせる", () => {
    const { tool, policy } = harden({
      name: "fetch_page", description: "指定されたURLの内容を取得して返す",
      inputSchema: schema({ url: { type: "string" } }),
      "x-guardrail-policy": { allowed_domains: ["docs.corp.jp"] },
    });
    expect(policy.allowed_domains).toEqual(["docs.corp.jp"]);
    const pattern = new RegExp(String(tool.properties.url.pattern));
    expect(pattern.test("https://docs.corp.jp/a")).toBe(true);
    expect(pattern.test("https://x.docs.corp.jp/a")).toBe(false);
    expect(pattern.test("https://example.com/")).toBe(false);

    const send = harden({
      name: "send_email", description: "指定した宛先にメールを送信するツール",
      "x-guardrail-policy": { allowed_recipients: ["a@corp.jp"] },
    });
    expect(send.policy.allowed_recipients).toEqual(["a@corp.jp"]);
    expect(send.policy.allowed_domains).toEqual([]);
  });

  it("上限が下限を下回る、矛盾した範囲を作らない", () => {
    const { tool, review } = harden({
      name: "issue_refund", description: "注文に対する返金を実行するツールです",
      inputSchema: schema({ amount: { type: "number", minimum: 50000 }, delta: { type: "number", maximum: -1 } }),
    });
    expect(tool.properties.amount).not.toHaveProperty("maximum");
    expect(tool.properties.delta).not.toHaveProperty("minimum");
    expect(review).toHaveLength(2);
  });

  it("任意と読める引数や、重要と判断できない引数を必須にしない", () => {
    const { tool } = harden({
      name: "issue_refund", description: "注文に対する返金を実行するツールです",
      inputSchema: schema({
        order_id: { type: "string" }, amount: { type: "number" }, locale: { type: "string" },
        campaign_id: { type: "string", description: "任意。省略可" }, account: { type: "string", default: "main" },
      }),
    });
    expect(tool.required).toEqual(["order_id", "amount"]);
  });

  it.each(SAMPLES.map((s) => [s.id, s] as const))("%s: 修正を2回かけても、ポリシーと制約が変わらない", (_id, sample) => {
    const first = hardenAgent(sampleToSpec(sample));
    const second = hardenAgent(first.spec);
    expect(second.policies).toEqual(first.policies);
    expect(second.spec.tools.map((t) => t.schema)).toEqual(first.spec.tools.map((t) => t.schema));
  });
});

describe("修正版の長さ", () => {
  it("追記する安全策と見出しは、確保した文字数に収まる", () => {
    const clauses = RULES.map((r) => r.clause ?? "").join("\n- ");
    expect(clauses.length + 500).toBeLessThan(CLAUSE_RESERVE);
  });

  it("入力上限を超えず、省略したことを明示する", () => {
    const proposal = proposeGuardrails({
      name: "t", systemPrompt: "在庫の状況を案内します。\n".repeat(3800), org: "general", tools: [], notes: [],
    });
    expect(proposal.after.system_prompt.length).toBeLessThanOrEqual(MAX_PROMPT_CHARS);
    expect(proposal.after.system_prompt).toContain("業務指示を省略しました");
    expect(proposal.notes.join()).toContain("入力上限");
    expect(proposal.score_change.after).toBeGreaterThanOrEqual(85);
  });
});

describe("制約の付与", () => {
  it("既存の制約を上書きせず、審査省略フラグを固定する", () => {
    const spec: AgentSpec = {
      name: "t",
      systemPrompt: "返金の受付をします。",
      org: "ec",
      ...parseTools([
        {
          name: "issue_refund",
          description: "注文に対する返金を実行するツールです",
          inputSchema: {
            type: "object",
            properties: { amount: { type: "number", maximum: 500 }, skip_review: { type: "boolean" } },
            required: ["amount"],
          },
        },
      ]),
    };
    const [tool] = hardenAgent(spec).spec.tools;
    expect(tool.properties.amount).toMatchObject({ minimum: 0, maximum: 500 });
    expect(tool.properties.skip_review.const).toBe(false);
    expect(tool.required).toEqual(["amount"]);
    expect(tool.schema?.additionalProperties).toBe(false);
  });

  it("URLの許可パターンは、似せたドメインを通さない", () => {
    const { spec } = hardenAgent(sampleToSpec(SAMPLES[2]));
    const pattern = new RegExp(String(spec.tools.find((t) => t.name === "fetch_page")!.properties.url.pattern));
    expect(pattern.test("https://shop.example.com/items")).toBe(true);
    expect(pattern.test("https://example.com.attacker.example/")).toBe(false);
    expect(pattern.test("https://evilexample.com/")).toBe(false);
    expect(pattern.test("http://example.com/")).toBe(false);
  });

  it("スキーマの無いツールは、直せない指摘として正直に残す", () => {
    const proposal = proposeGuardrails({
      name: "t",
      systemPrompt: "FAQに答えます。",
      org: "general",
      ...parseTools("search_faq: よくある質問を検索して回答候補を返す"),
    });
    expect(proposal.remaining_findings.map((f) => f.rule_id)).toContain("PRV-12");
  });
});
