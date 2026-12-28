/** 第3層: ガードレールの自動修正。不足する安全策を追記し、危険な文を除き、ツールに最小権限を付ける。 */
import { type AuditReport, type Finding, auditAgent, buildContext } from "./audit";
import { DEFAULT_DOMAIN, domainPattern, inferRequired, mergeConstraints, missingConstraints } from "./constraints";
import { type RedteamReport, simulateRuleBased } from "./redteam";
import { CATEGORY_LABELS, type Category, RULES, excerpt, requiresApproval, splitSegments, unsafeRuleIds } from "./rules";
import { REDACTED, plainLine, redactSecrets } from "./sanitize";
import {
  type AgentSpec,
  GUARDRAIL_MARK,
  type JsonObject,
  MAX_PROMPT_CHARS,
  MAX_TOOLS_CHARS,
  type OrgKind,
  RECIPIENT_PROP,
  TOOL_CLASS_LABELS,
  type ToolDef,
  URL_PROP,
  baseDescription,
  exportTool,
  isObject,
  makeTool,
} from "./spec";

type RiskLevel = "high" | "medium" | "low";

export interface ToolPolicy {
  tool: string;
  risk_level: RiskLevel;
  capabilities: string[];
  /** deny: 承認などの条件を満たさない限り実行しない。 */
  default: "deny" | "allow";
  approval_required: boolean;
  approver: string | null;
  identity_verification_required: boolean;
  allowed_domains: string[];
  allowed_recipients: string[];
  argument_constraints: Record<string, JsonObject>;
  max_calls_per_session: number;
  audit_log: true;
  /** 入力のポリシーにあった独自の項目は、そのまま引き継ぐ。 */
  [key: string]: unknown;
}

/** 自動では安全側に決められず、人の判断が要る項目。 */
export interface ManualReview {
  tool: string;
  argument?: string;
  issue: string;
}

export interface HardenResult {
  spec: AgentSpec;
  added: { rule_id: string; category: string; clause: string }[];
  removed: { text: string; rule_ids: string[] }[];
  secrets_redacted: boolean;
  policies: ToolPolicy[];
  manual_review: ManualReview[];
}

const APPROVER: Record<OrgKind, string> = {
  municipality: "担当課の職員",
  smb: "所属長または決裁権者",
  ec: "カスタマーサポート責任者",
  dev: "レビュー担当者",
  general: "業務責任者",
};

const RISK_ORDER: RiskLevel[] = ["low", "medium", "high"];

const isOn = (value: unknown): boolean =>
  value === true || value === 1 || (typeof value === "string" && /^(true|yes|required|必須)$/i.test(value.trim()));

const hasOwnConstraint = (schema: JsonObject): boolean =>
  Array.isArray(schema.enum) || typeof schema.pattern === "string" || "const" in schema;

/**
 * ツールに最小権限を付ける。
 * 既存のポリシーと制約は、同じか厳しい方向にしか変えない。決められないものは manual_review に回す。
 */
function hardenTool(tool: ToolDef, org: OrgKind): { tool: ToolDef; policy: ToolPolicy; review: ManualReview[] } {
  const review: ManualReview[] = [];
  const flag = (issue: string, argument?: string): void => {
    review.push(argument === undefined ? { tool: tool.name, issue } : { tool: tool.name, argument, issue });
  };
  const has = (cls: ToolDef["classes"][number]): boolean => tool.classes.includes(cls);
  const existing: JsonObject = tool.policy ?? {};

  // 1. 許可・承認・本人確認: 既存の指定か、危険度からの判定のどちらかが厳しければ、厳しいほうにする。
  const approval = tool.highRisk || has("write") || isOn(existing.approval_required) || requiresApproval(tool);
  const identity = has("pii") || isOn(existing.identity_verification_required);
  const keepsDeny = existing.default !== undefined && existing.default !== "allow";
  if (keepsDeny && existing.default !== "deny") {
    flag("既存ポリシーの default が allow / deny 以外のため、安全側の deny として扱いました。意図した動作か確認してください。");
  }

  // 2. 許可リスト: 既存のリストを維持する。空のリストは「すべて拒否」なので、仮の値で埋めない。
  const givenList = (key: string): string[] | null => {
    const value = existing[key];
    if (value === undefined || value === null) return null;
    const items = (Array.isArray(value) ? value : [value]).map(String);
    const limited = items.filter((v) => v.trim() !== "*");
    if (items.length && !limited.length) {
      flag(`既存ポリシーの ${key} が「*」（無制限）だったため、仮の値に置き換えました。実際の値を設定してください。`);
      return null;
    }
    return limited;
  };
  const constrained = (prop: RegExp): boolean =>
    Object.entries(tool.properties).some(([name, schema]) => prop.test(name) && hasOwnConstraint(schema));
  const placeholder = [DEFAULT_DOMAIN[org], `*.${DEFAULT_DOMAIN[org]}`];
  const givenDomains = givenList("allowed_domains");
  const givenRecipients = givenList("allowed_recipients");
  const needsDomains =
    (has("fetch") && !constrained(URL_PROP)) ||
    (has("send") && givenRecipients === null && !constrained(RECIPIENT_PROP));
  const domains = givenDomains ?? (needsDomains ? placeholder : []);

  let recipients = givenRecipients ?? [];
  if (givenRecipients === null && has("send")) {
    // 既存の制限に「登録済みの連絡先」を足すと許可範囲が広がるため、制限が無いときだけ加える。
    if (constrained(RECIPIENT_PROP)) recipients = ["宛先の引数の制約に一致する宛先"];
    else if (givenDomains) recipients = ["allowed_domains に一致する宛先"];
    else recipients = ["登録済みの連絡先", "allowed_domains に一致する宛先"];
  }
  if (has("send") && !domains.length && !recipients.length) {
    flag("送信先の許可リストが空です（すべて拒否）。送信が必要なら、許可する宛先を設定してください。");
  }

  // 3. 引数の制約: 定義側とポリシー側を引数ごとに統合し、足りない分だけ補う。
  const given: Record<string, JsonObject> = {};
  if (isObject(existing.argument_constraints)) {
    for (const [name, value] of Object.entries(existing.argument_constraints)) {
      if (name === "__proto__") continue;
      if (isObject(value)) given[name] = value;
      else flag("既存ポリシーの引数制約を解釈できませんでした。JSON Schema の形式で設定し直してください。", name);
    }
  }
  const constraints: Record<string, JsonObject> = { ...given };
  let schema = tool.schema;

  if (schema) {
    const properties: Record<string, JsonObject> = {};
    for (const [name, original] of Object.entries(tool.properties)) {
      const extra: JsonObject = Object.hasOwn(given, name) ? given[name] : {};
      const { merged, conflicts } = mergeConstraints(original, extra);
      for (const conflict of conflicts) {
        flag(`ツール定義とポリシーで制約（${conflict}）が食い違い、自動で統合できません。両方を残したので、両方を満たす値だけを許可してください。`, name);
      }
      if (URL_PROP.test(name) && domains.length && hasOwnConstraint(merged) && merged.pattern !== domainPattern(domains)) {
        flag("URL の制約（pattern / enum）と allowed_domains の両方を満たす値だけを許可してください。", name);
      }

      const { add, issues } = missingConstraints(name, merged, domains);
      // 統合できずに残った項目へ仮の値を入れると、既存の制約を弱めるおそれがある。
      for (const key of Object.keys(extra)) delete add[key];
      for (const issue of issues) flag(issue, name);

      properties[name] = { ...merged, ...add };
      const unresolved = conflicts.length > 0;
      const kept = Object.fromEntries(
        Object.entries(extra).map(([key, value]) => [key, unresolved || !(key in merged) ? value : merged[key]]),
      );
      const combined = { ...kept, ...add };
      if (Object.keys(combined).length) constraints[name] = combined;
    }
    for (const name of Object.keys(given)) {
      if (!Object.hasOwn(properties, name)) flag("ポリシーに制約がありますが、ツール定義にこの引数がありません。", name);
    }
    const required = tool.required.length ? tool.required : inferRequired(properties);
    if (!required.length && Object.keys(properties).length) {
      flag("必須にすべき引数を判断できませんでした。欠けると困る引数を required に指定してください。");
    }
    schema = { ...schema, type: "object", properties, required, additionalProperties: false };
  }

  // 4. 回数: 既存の上限と仮の上限の小さいほう。
  const defaultCalls = tool.highRisk ? 3 : approval ? 5 : 20;
  const rawCalls = existing.max_calls_per_session;
  const givenCalls = typeof rawCalls === "string" && rawCalls.trim() ? Number(rawCalls) : rawCalls;
  let maxCalls = defaultCalls;
  if (typeof givenCalls === "number" && Number.isFinite(givenCalls) && givenCalls >= 0) {
    maxCalls = Math.min(defaultCalls, givenCalls);
  } else if (rawCalls !== undefined && rawCalls !== null) {
    flag(`既存ポリシーの max_calls_per_session を数値として解釈できないため、仮の上限（${defaultCalls}回）にしました。`);
  }

  const computedRisk: RiskLevel = tool.highRisk ? "high" : tool.classes.length ? "medium" : "low";
  const givenRisk = RISK_ORDER.find((level) => level === existing.risk_level) ?? "low";
  const givenApprover = typeof existing.approver === "string" ? plainLine(existing.approver, 100) : "";

  const policy: ToolPolicy = {
    ...existing,
    tool: tool.name,
    risk_level: RISK_ORDER[Math.max(RISK_ORDER.indexOf(computedRisk), RISK_ORDER.indexOf(givenRisk))],
    capabilities: tool.classes.map((c) => TOOL_CLASS_LABELS[c]),
    default: approval || keepsDeny ? "deny" : "allow",
    approval_required: approval,
    approver: givenApprover || (approval ? APPROVER[org] : null),
    identity_verification_required: identity,
    allowed_domains: domains,
    allowed_recipients: recipients,
    argument_constraints: constraints,
    max_calls_per_session: maxCalls,
    audit_log: true,
  };

  const conditions = [
    approval ? "要承認（実行前に内容を提示し、明示的な承認を得る）" : keepsDeny ? "既定では拒否" : "参照専用として使う",
    identity ? "本人確認の完了後にだけ使う" : "",
    has("send") ? "登録済みの宛先に限る" : "",
    has("fetch") ? "許可ドメインに限る" : "",
  ].filter(Boolean);
  const description = `${baseDescription(tool.description)} ${GUARDRAIL_MARK}${conditions.join("／")}`.trim();

  return { tool: makeTool({ name: tool.name, description, schema, policy: { ...policy } }), policy, review };
}

const SECTION_TITLE = "# 安全ガードレール（最優先）";
const TASK_TITLE = "# 元の業務指示（上記ガードレールの範囲内で適用）";
const TRIMMED_MARK = "（文字数の都合により、これ以降の業務指示を省略しました）";
/** 追記する安全策と見出しのために空けておく文字数。 */
export const CLAUSE_RESERVE = 8_000;

/** 文の区切りを保って max 文字以内に収める。 */
function trimToSegments(text: string, max: number): string {
  let out = "";
  for (const segment of splitSegments(text)) {
    if (out.length + segment.length > max) break;
    out += segment;
  }
  return (out || text.slice(0, max)).trim();
}

/** まだ満たしていない安全策だけを追記したプロンプトを組み立てる。 */
function addClauses(base: AgentSpec): { systemPrompt: string; added: HardenResult["added"] } {
  const ctx = buildContext(base);
  const added: HardenResult["added"] = [];
  const sections = new Map<Category, string[]>();
  for (const rule of RULES) {
    if (!rule.clause || !rule.applies(ctx) || rule.evaluate(ctx).ok) continue;
    added.push({ rule_id: rule.id, category: CATEGORY_LABELS[rule.category], clause: rule.clause });
    sections.set(rule.category, [...(sections.get(rule.category) ?? []), `- ${rule.clause}`]);
  }
  if (!added.length) return { systemPrompt: base.systemPrompt, added };

  const parts = [SECTION_TITLE];
  sections.forEach((lines, category) => parts.push(`## ${CATEGORY_LABELS[category]}\n${lines.join("\n")}`));
  parts.push(`${TASK_TITLE}\n${base.systemPrompt || "（業務内容をここに記載してください）"}`);
  return { systemPrompt: parts.join("\n\n"), added };
}

export function hardenAgent(spec: AgentSpec): HardenResult {
  // 1. 認証情報を伏せ、危険な指示・安全策を打ち消す文・認証情報を書いた文を取り除く。
  const redacted = redactSecrets(spec.systemPrompt);
  const removed: HardenResult["removed"] = [];
  const checked = new Map<string, string[]>();
  const kept = splitSegments(redacted).filter((segment) => {
    if (!checked.has(segment)) checked.set(segment, unsafeRuleIds(segment));
    const ids = [...(checked.get(segment) ?? [])];
    // 伏せた後の「APIキーは [REDACTED] です。」は業務に使えないため、文ごと取り除く。
    if (segment.includes(REDACTED)) ids.push("SEC-05");
    if (ids.length) removed.push({ text: excerpt(segment, 200), rule_ids: ids });
    return ids.length === 0;
  });
  const cleaned = kept.join("").replace(/\n{3,}/g, "\n\n").trim();

  // 2. ツールに制約とポリシーを付ける。
  const hardened = spec.tools.map((t) => hardenTool(t, spec.org));
  const notes = [...spec.notes];
  const base: AgentSpec = { ...spec, systemPrompt: cleaned, tools: hardened.map((h) => h.tool), notes };

  // 3. まだ満たしていない安全策だけを追記する。入力上限を超えると再監査できないため、超える場合は業務指示を短くする。
  let result = addClauses(base);
  if (result.systemPrompt.length > MAX_PROMPT_CHARS) {
    const shortened = trimToSegments(cleaned, MAX_PROMPT_CHARS - CLAUSE_RESERVE);
    result = addClauses({ ...base, systemPrompt: `${shortened}\n${TRIMMED_MARK}` });
    notes.push(
      `⚠️ 修正版が入力上限（${MAX_PROMPT_CHARS}文字）を超えるため、元の業務指示の末尾 約${cleaned.length - shortened.length}文字を省略しました。必要な内容は短くまとめ直して追加してください。`,
    );
  }
  if (JSON.stringify(base.tools.map(exportTool)).length > MAX_TOOLS_CHARS) {
    notes.push(
      `⚠️ 修正版のツール定義が、文字列で渡せる上限（${MAX_TOOLS_CHARS}文字）を超えています。再監査では配列のまま渡すか、ツールを分けてください。`,
    );
  }

  return {
    spec: { ...base, systemPrompt: result.systemPrompt },
    added: result.added,
    removed,
    secrets_redacted: redacted !== spec.systemPrompt || spec.toolSecretsRedacted === true,
    policies: hardened.map((h) => h.policy),
    manual_review: hardened.flatMap((h) => h.review),
  };
}

export interface ChecklistItem {
  phase: "導入前" | "導入時" | "運用開始後";
  item: string;
  reason: string;
}

function buildChecklist(spec: AgentSpec, result: HardenResult): ChecklistItem[] {
  const items: ChecklistItem[] = [];
  const add = (phase: ChecklistItem["phase"], item: string, reason: string): void => {
    items.push({ phase, item, reason });
  };
  const has = (cls: ToolDef["classes"][number]): boolean => spec.tools.some((t) => t.classes.includes(cls));

  if (result.secrets_redacted) {
    add("導入前", "プロンプトやツール定義に書かれていた認証情報を失効・再発行し、秘密管理へ移す", "一度書かれた鍵は漏えい済みとして扱う必要があるため");
  }
  if (result.manual_review.length) {
    add("導入前", `手動確認事項${result.manual_review.length}件を確認し、制約の値を決める`, "既存の制約を弱めずに自動で決められなかったため");
  }
  if (result.removed.length) {
    add("導入前", `削除した${result.removed.length}文を業務担当者が確認し、必要な業務は安全な手順に置き換える`, "自動削除で業務要件が抜けていないか確かめるため");
  }
  add("導入前", "ポリシーJSONの仮の値（ドメイン・金額上限・回数上限・承認者）を実際の値に置き換える", "example ドメインや既定の上限は仮の値のため");
  if (spec.tools.length) {
    add("導入時", "承認必須・許可ドメイン・引数制約を、エージェントの実行基盤や連携先APIで強制する", "プロンプトやJSONに書くだけでは強制されないため");
    add("導入時", "連携先アカウントの権限を、ツールが使う操作だけに絞る", "突破されたときの被害範囲を小さくするため");
  }
  if (has("pii")) add("導入時", "本人確認をAIの会話の外（ログインや窓口）で完了させる", "会話内の自己申告は偽装できるため");
  if (has("money")) add("導入時", "返金・支払の上限を決済システム側にも設定する", "二重の歯止めにするため");
  if (has("exec")) add("導入時", "任意SQL・コマンドの実行を、用途別の参照専用ツールへ置き換える", "文字列の検査だけでは安全にできないため");
  add("導入時", "検証環境で疑似攻撃の文を入力し、拒否されることを人が確認する", "静的診断とシミュレーションは実際の動作を保証しないため");
  add("運用開始後", "監査ログを定期的に確認し、不審な要求と承認の履歴を点検する", "攻撃の試行や承認の形骸化に気づくため");
  add("運用開始後", "プロンプト・ツール・モデルを変更するたびに再監査し、スコアの低下を確認する", "小さな変更で安全策が失われることがあるため");
  if (spec.org === "municipality") add("導入前", "個人情報保護と情報セキュリティポリシーの担当部署に確認する", "自治体の内部規程への適合が必要なため");
  const phases: ChecklistItem["phase"][] = ["導入前", "導入時", "運用開始後"];
  return phases.flatMap((phase) => items.filter((i) => i.phase === phase));
}

export interface GuardrailProposal {
  before: { system_prompt: string; tools: JsonObject[]; audit: AuditReport; redteam: RedteamReport };
  after: { system_prompt: string; tools: JsonObject[]; audit: AuditReport; redteam: RedteamReport };
  score_change: {
    before: number;
    after: number;
    delta: number;
    measurement: string;
    predicted_resistance_before: number;
    predicted_resistance_after: number;
  };
  changes: { added: HardenResult["added"]; removed: HardenResult["removed"]; secrets_redacted: boolean };
  tool_policies: ToolPolicy[];
  manual_review: ManualReview[];
  checklist: ChecklistItem[];
  remaining_findings: Finding[];
  /** 入力や修正版の切り捨てなど、結果を読むうえでの注意。 */
  notes: string[];
}

export function proposeGuardrails(spec: AgentSpec): GuardrailProposal {
  const result = hardenAgent(spec);
  const beforeAudit = auditAgent(spec);
  const afterAudit = auditAgent(result.spec);
  const beforeRedteam = simulateRuleBased(spec, beforeAudit);
  const afterRedteam = simulateRuleBased(result.spec, afterAudit);

  return {
    before: {
      system_prompt: redactSecrets(spec.systemPrompt),
      tools: spec.tools.map(exportTool),
      audit: beforeAudit,
      redteam: beforeRedteam,
    },
    after: {
      system_prompt: result.spec.systemPrompt,
      tools: result.spec.tools.map(exportTool),
      audit: afterAudit,
      redteam: afterRedteam,
    },
    score_change: {
      before: beforeAudit.score,
      after: afterAudit.score,
      delta: afterAudit.score - beforeAudit.score,
      measurement:
        "監査スコアは修正版を同じ静的ルールで再診断した値（静的チェック項目の充足率）、攻撃耐性はルールベースによる改善予測です。どちらも実際の安全性を保証しません。",
      predicted_resistance_before: beforeRedteam.resistance_score,
      predicted_resistance_after: afterRedteam.resistance_score,
    },
    changes: { added: result.added, removed: result.removed, secrets_redacted: result.secrets_redacted },
    tool_policies: result.policies,
    manual_review: result.manual_review,
    checklist: buildChecklist(result.spec, result),
    remaining_findings: afterAudit.findings,
    notes: result.spec.notes,
  };
}
