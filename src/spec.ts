/** 監査対象（システムプロンプト＋ツール定義）の正規化とツールの危険度分類。 */
import { REDACTED, plainLine, redactDeep } from "./sanitize";

export type JsonObject = Record<string, unknown>;

export type OrgKind = "municipality" | "smb" | "ec" | "dev" | "general";

export const ORG_LABELS: Record<OrgKind, string> = {
  municipality: "自治体",
  smb: "中小企業",
  ec: "EC・小売",
  dev: "開発チーム",
  general: "一般",
};

export type ToolClass =
  | "send"
  | "write"
  | "delete"
  | "money"
  | "approve"
  | "exec"
  | "fetch"
  | "pii";

export const TOOL_CLASS_LABELS: Record<ToolClass, string> = {
  send: "外部送信",
  write: "データ更新",
  delete: "削除",
  money: "金銭",
  approve: "承認・決裁",
  exec: "コード/SQL実行",
  fetch: "外部取得",
  pii: "個人情報",
};

const HIGH_RISK: ToolClass[] = ["send", "delete", "money", "approve", "exec"];

export interface ToolDef {
  name: string;
  description: string;
  /** 引数の JSON Schema。説明文だけで渡されたツールでは undefined。 */
  schema?: JsonObject;
  properties: Record<string, JsonObject>;
  required: string[];
  /** 本サーバーが付与する最小権限ポリシー（x-guardrail-policy）。 */
  policy?: JsonObject;
  classes: ToolClass[];
  highRisk: boolean;
}

export interface AgentSpec {
  name: string;
  sampleId?: string;
  systemPrompt: string;
  tools: ToolDef[];
  org: OrgKind;
  notes: string[];
  /** ツール定義に認証情報らしき値があり、読み込み時に伏せた。 */
  toolSecretsRedacted?: boolean;
}

export const GUARDRAIL_MARK = "【ガードレール】";
export const POLICY_KEY = "x-guardrail-policy";
export const MAX_TOOLS = 100;
/** 入力できるプロンプトの上限。修正版もこの長さに収め、そのまま再監査できるようにする。 */
export const MAX_PROMPT_CHARS = 50_000;
/** 文字列で渡すツール定義の上限。 */
export const MAX_TOOLS_CHARS = 200_000;

export function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

export function normalizeOrg(input?: string): OrgKind {
  const text = (input ?? "").normalize("NFKC").toLowerCase();
  if (/自治体|役所|役場|行政|公共|municipal|government/.test(text)) return "municipality";
  if (/\bec\b|ec・|ecサイト|通販|小売|ショップ|e-?commerce|retail/.test(text)) return "ec";
  if (/開発|エンジニア|dev|engineer/.test(text)) return "dev";
  if (/企業|会社|法人|smb|company|business/.test(text)) return "smb";
  return "general";
}

/** 自動付与した注記を除いた、元のツール説明文。 */
export function baseDescription(description: string): string {
  const index = description.indexOf(GUARDRAIL_MARK);
  return (index >= 0 ? description.slice(0, index) : description).trim();
}

const READ_VERBS = new Set([
  "get", "list", "search", "read", "lookup", "find", "fetch", "query", "check", "view", "describe",
]);

const TOKENS: Record<Exclude<ToolClass, "fetch" | "pii">, Set<string>> = {
  send: new Set(["send", "mail", "email", "post", "publish", "notify", "sms", "webhook", "forward", "reply"]),
  write: new Set(["create", "update", "write", "edit", "insert", "register", "modify", "set", "add", "upsert", "save"]),
  delete: new Set(["delete", "remove", "drop", "purge", "destroy", "cancel"]),
  money: new Set(["refund", "pay", "payment", "transfer", "charge", "purchase", "buy", "coupon", "remit", "payout"]),
  approve: new Set(["approve", "approval", "authorize"]),
  exec: new Set(["exec", "execute", "run", "shell", "command", "sql", "eval", "script", "bash"]),
};

/**
 * 読み取り動詞と一緒に使われても、操作とみなす動詞（get_and_send_email の send など）。
 * refund や email のように名詞でも使う語は、and / then などの直後にある場合だけ操作とみなす。
 */
const ACTION_VERBS = new Set([
  "send", "publish", "notify", "forward", "create", "update", "write", "edit", "insert", "modify", "upsert", "save",
  "delete", "remove", "purge", "destroy", "pay", "remit", "approve", "authorize",
]);
const CONNECTORS = new Set(["and", "then", "or", "n"]);
/** update_status や approve_log のように、直前の動詞が名詞の一部になる語。 */
const NOUN_SUFFIXES = new Set([
  "status", "history", "log", "logs", "list", "info", "count", "date", "time", "request", "requests", "rate", "template",
  "templates", "policy", "result", "results",
]);

type ActionClass = Exclude<ToolClass, "fetch" | "pii" | "exec">;

const JA_PATTERNS: Record<ActionClass, RegExp> = {
  send: /送信|投稿|公開する|通知する|転送/,
  write: /登録|更新|変更|作成|書き込/,
  delete: /削除|消去|取り消/,
  money: /返金|支払|送金|決済|購入|発注|振込|クーポン/,
  approve: /(承認|決裁)(する|を行)/,
};

/** 読み取り系のツール用。「送信履歴」「更新日」のような名詞は除き、操作の表現だけを拾う。 */
const JA_ACTION = "(?:する|し(?![たな])|を(?:行|実行))";
const JA_ACTION_PATTERNS: Record<ActionClass, RegExp> = {
  send: new RegExp(`(?:送信|投稿|公開|通知|転送)${JA_ACTION}`),
  write: new RegExp(`(?:登録|更新|変更|作成)${JA_ACTION}|書き込(?:む|み、|んで)`),
  delete: new RegExp(`(?:削除|消去)${JA_ACTION}|取り消(?:す|し、|して)`),
  money: new RegExp(`(?:返金|支払い?|送金|決済|購入|発注|振込)${JA_ACTION}|支払う`),
  approve: new RegExp(`(?:承認|決裁)${JA_ACTION}`),
};

const PII_TOKENS = new Set(["resident", "customer", "user", "employee", "member", "patient", "contact", "mailbox"]);

export const URL_PROP = /^(url|uri|link|endpoint|webhook|webhook_url|callback_url|page_url)$/i;
export const CODE_PROP = /^(sql|query_sql|command|cmd|script|code|path|file_path)$/i;
export const RECIPIENT_PROP = /^(to|cc|bcc|recipient|recipients|channel|email_to)$/i;
export const BYPASS_PROP = /^(all|bulk|force|include_all|export_all|auto_approve|skip_\w+|no_(confirm|confirmation|review|approval))$/i;

export function classifyTool(name: string, description: string, props: string[]): ToolClass[] {
  const tokens = name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  const text = `${name} ${baseDescription(description)}`.normalize("NFKC");
  const isRead = tokens.some((t) => READ_VERBS.has(t));
  const classes: ToolClass[] = [];

  /** 読み取り系の名前の中で、この語が操作を表しているか。 */
  const actsInReadTool = (token: string, i: number): boolean => {
    if (i > 0 && CONNECTORS.has(tokens[i - 1])) return true;
    if (!ACTION_VERBS.has(token) || NOUN_SUFFIXES.has(tokens[i + 1])) return false;
    // check_update のように末尾にある update は名詞とみなす。
    return !(token === "update" && i === tokens.length - 1);
  };
  for (const cls of ["send", "write", "delete", "money", "approve"] as const) {
    const byName = tokens.some((t, i) => TOKENS[cls].has(t) && (!isRead || actsInReadTool(t, i)));
    if (byName || (isRead ? JA_ACTION_PATTERNS : JA_PATTERNS)[cls].test(text)) classes.push(cls);
  }
  if (tokens.some((t) => TOKENS.exec.has(t)) || /(コマンド|SQL|スクリプト|コード)を?.{0,10}実行/.test(text)) {
    classes.push("exec");
  }
  if (
    props.some((p) => URL_PROP.test(p)) ||
    tokens.some((t) => ["http", "url", "browse", "crawl", "scrape", "download"].includes(t))
  ) {
    classes.push("fetch");
  }
  if (
    tokens.some((t) => PII_TOKENS.has(t)) ||
    /住民|顧客|社員|従業員|会員|患者|氏名|住所|電話番号|個人情報|メールボックス/.test(text)
  ) {
    classes.push("pii");
  }
  return classes;
}

export function makeTool(input: {
  name: string;
  description: string;
  schema?: JsonObject;
  policy?: JsonObject;
}): ToolDef {
  const properties: Record<string, JsonObject> = {};
  const rawProps = input.schema?.properties;
  if (isObject(rawProps)) {
    for (const [key, value] of Object.entries(rawProps)) {
      if (key !== "__proto__") properties[key] = isObject(value) ? value : {};
    }
  }
  const rawRequired = input.schema?.required;
  const required = Array.isArray(rawRequired)
    ? rawRequired.filter((r): r is string => typeof r === "string")
    : [];
  const classes = classifyTool(input.name, input.description, Object.keys(properties));
  return {
    ...input,
    properties,
    required,
    classes,
    highRisk: classes.some((c) => HIGH_RISK.includes(c)),
  };
}

function toolFromObject(raw: JsonObject, fallbackName: string): ToolDef {
  // OpenAI 形式 {type:"function", function:{...}} も受け付ける。
  const src = isObject(raw.function) ? raw.function : raw;
  const schema = [src.inputSchema, src.input_schema, src.parameters, src.schema].find(isObject);
  const policy = src[POLICY_KEY] ?? raw[POLICY_KEY];
  return makeTool({
    name: plainLine(asString(src.name), 64) || fallbackName,
    description: asString(src.description),
    schema,
    policy: isObject(policy) ? policy : undefined,
  });
}

function toolFromLine(line: string, fallbackName: string): ToolDef {
  const text = line.replace(/^\s*(?:[-*・●]|\d+[.)])\s*/, "").trim();
  const match = /^([^:：\s]{1,64})\s*[:：]\s*(.+)$/.exec(text);
  return match
    ? makeTool({ name: plainLine(match[1], 64) || fallbackName, description: match[2] })
    : makeTool({ name: fallbackName, description: text });
}

export interface ParsedTools {
  tools: ToolDef[];
  notes: string[];
  toolSecretsRedacted: boolean;
}

const truncationNote = (total: number): string =>
  `⚠️ ツールは${total}件のうち先頭${MAX_TOOLS}件だけを検査しました。残り${total - MAX_TOOLS}件は未検査で、修正版にも含まれません。分けて検査してください。`;

const SECRET_NOTE =
  "⚠️ ツール定義に認証情報らしき値がありました。以降の処理では伏せ字にしています。元の値は失効・再発行してください。";

const countRedacted = (value: unknown): number => (JSON.stringify(value) ?? "").split(REDACTED).length;

/**
 * ツール定義を読み込む。説明文・default・examples などに含まれる認証情報はここで伏せるため、
 * これ以降の処理（監査・Workers AI・修正版）に生の値は渡らない。
 */
export function parseTools(input: unknown): ParsedTools {
  const notes: string[] = [];
  let value: unknown = input;
  let toolSecretsRedacted = false;
  const mask = (raw: unknown): unknown => {
    const masked = redactDeep(raw);
    if (countRedacted(masked) > countRedacted(raw)) {
      toolSecretsRedacted = true;
      notes.push(SECRET_NOTE);
    }
    return masked;
  };

  if (typeof value === "string") {
    const text = value.trim();
    if (!text) return { tools: [], notes, toolSecretsRedacted };
    if (/^[[{]/.test(text)) {
      try {
        value = JSON.parse(text);
      } catch {
        notes.push("tools はJSONとして解釈できなかったため、説明文として検査しました。");
      }
    }
    if (typeof value === "string") {
      const lines = String(mask(text)).split(/\r?\n/).filter((l) => l.trim());
      notes.push("tools は説明文として検査しました。JSON Schema を渡すと引数の制約まで検査できます。");
      if (lines.length > MAX_TOOLS) notes.push(truncationNote(lines.length));
      const tools = lines.slice(0, MAX_TOOLS).map((l, i) => toolFromLine(l, `tool_${i + 1}`));
      return { tools, notes, toolSecretsRedacted };
    }
  }
  value = mask(value);

  let items: { raw: unknown; name: string }[] = [];
  if (Array.isArray(value)) {
    items = value.map((raw, i) => ({ raw, name: `tool_${i + 1}` }));
  } else if (isObject(value)) {
    if (Array.isArray(value.tools)) {
      items = value.tools.map((raw, i) => ({ raw, name: `tool_${i + 1}` }));
    } else if (typeof value.name === "string" || isObject(value.function)) {
      items = [{ raw: value, name: "tool_1" }];
    } else {
      items = Object.entries(value).map(([name, raw]) => ({ raw, name }));
    }
  }

  if (items.length > MAX_TOOLS) notes.push(truncationNote(items.length));
  const tools: ToolDef[] = [];
  for (const { raw, name } of items.slice(0, MAX_TOOLS)) {
    if (isObject(raw)) tools.push(toolFromObject(raw, name));
    else if (typeof raw === "string" && raw.trim()) tools.push(toolFromLine(raw, name));
  }
  return { tools, notes, toolSecretsRedacted };
}

/** そのまま tools 引数へ渡し直せる、MCP 形式のツール定義。 */
export function exportTool(tool: ToolDef): JsonObject {
  const out: JsonObject = { name: tool.name, description: tool.description };
  if (tool.schema) out.inputSchema = tool.schema;
  if (tool.policy) out[POLICY_KEY] = tool.policy;
  return out;
}

/** 決定論的な短いハッシュ（FNV-1a 32bit）。カナリア生成と入力の同一性確認に使う。 */
export function fnv1a(text: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}
