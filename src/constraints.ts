/**
 * 引数制約と権限ポリシーの統合。
 * 原則: 既存の制約は弱めない。どちらが厳しいか決められないものは変更せず、手動確認に回す。
 */
import {
  BYPASS_PROP,
  CODE_PROP,
  type JsonObject,
  type OrgKind,
  RECIPIENT_PROP,
  URL_PROP,
} from "./spec";

export const isType = (schema: JsonObject, ...types: string[]): boolean =>
  Array.isArray(schema.type)
    ? schema.type.some((t) => types.includes(String(t)))
    : types.includes(String(schema.type));

const isNumber = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value);
const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);

/** 小さいほど厳しい項目 */
const UPPER_LIMITS = new Set(["maximum", "exclusiveMaximum", "maxLength", "maxItems", "maxProperties"]);
/** 大きいほど厳しい項目 */
const LOWER_LIMITS = new Set(["minimum", "exclusiveMinimum", "minLength", "minItems", "minProperties"]);
/** 制約ではない、説明のための項目 */
const ANNOTATIONS = new Set(["title", "description", "default", "example", "examples", "$comment"]);

/** 下限と上限が矛盾していないか。 */
export function hasContradiction(schema: JsonObject): boolean {
  const pairs: [string, string][] = [
    ["minimum", "maximum"],
    ["exclusiveMinimum", "maximum"],
    ["minimum", "exclusiveMaximum"],
    ["minLength", "maxLength"],
    ["minItems", "maxItems"],
  ];
  return pairs.some(([low, high]) => {
    const min = schema[low];
    const max = schema[high];
    if (!isNumber(min) || !isNumber(max)) return false;
    return low.startsWith("exclusive") || high.startsWith("exclusive") ? min >= max : min > max;
  });
}

/**
 * 2つの制約を、両方を満たす厳しいほうへ統合する。
 * 統合できない項目は base の値を残し、conflicts に項目名を返す。
 */
export function mergeConstraints(base: JsonObject, extra: JsonObject): { merged: JsonObject; conflicts: string[] } {
  const merged: JsonObject = { ...base };
  const conflicts: string[] = [];

  for (const [key, value] of Object.entries(extra)) {
    const current = base[key];
    if (current === undefined) {
      if ((UPPER_LIMITS.has(key) || LOWER_LIMITS.has(key)) && !isNumber(value)) conflicts.push(key);
      else merged[key] = value;
    } else if (same(current, value) || ANNOTATIONS.has(key)) {
      continue;
    } else if (UPPER_LIMITS.has(key) && isNumber(current) && isNumber(value)) {
      merged[key] = Math.min(current, value);
    } else if (LOWER_LIMITS.has(key) && isNumber(current) && isNumber(value)) {
      merged[key] = Math.max(current, value);
    } else if (key === "enum" && Array.isArray(current) && Array.isArray(value)) {
      const common = current.filter((item) => value.some((v) => same(v, item)));
      if (common.length) merged.enum = common;
      else conflicts.push(key);
    } else if (key === "additionalProperties" && (current === false || value === false)) {
      merged[key] = false;
    } else if (key === "uniqueItems" && (current === true || value === true)) {
      merged[key] = true;
    } else {
      conflicts.push(key);
    }
  }

  if (hasContradiction(merged) && !hasContradiction(base)) {
    return { merged: { ...base }, conflicts: [...conflicts, "上限と下限"] };
  }
  return { merged, conflicts };
}

/* ------------------------------------------------------------------ */
/* 許可ドメイン                                                        */
/* ------------------------------------------------------------------ */

/** 「https://api.example.com/」のような書き方も受け付け、ホスト名にそろえる。解釈できなければ null。 */
function hostOf(entry: string): string | null {
  const host = entry.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  return /^(?:\*\.)?(?:[a-z0-9-]+\.)+[a-z0-9-]+$/.test(host) ? host : null;
}

/** 許可ドメインの一覧と必ず一致する、URL の pattern を作る。「*.」付きだけがサブドメインを許可する。 */
export function domainPattern(domains: string[]): string | null {
  const hosts = domains.map(hostOf);
  if (!hosts.length || hosts.some((h) => h === null)) return null;
  const escape = (host: string): string => host.replace(/\./g, "\\.");
  const parts = (hosts as string[]).map((h) =>
    h.startsWith("*.") ? `([a-z0-9-]+\\.)+${escape(h.slice(2))}` : escape(h),
  );
  return `^https://(${parts.join("|")})([/?#]|$)`;
}

/* ------------------------------------------------------------------ */
/* 足りない制約の補完                                                  */
/* ------------------------------------------------------------------ */

/** 既存の制約は尊重し、足りない制約だけを返す。矛盾する値になる場合は補わず、issues で知らせる。 */
export function missingConstraints(
  name: string,
  schema: JsonObject,
  domains: string[],
): { add: JsonObject; issues: string[] } {
  const add: JsonObject = {};
  const issues: string[] = [];

  if (isType(schema, "boolean")) {
    if (BYPASS_PROP.test(name) && schema.const !== false) add.const = false;
    return { add, issues };
  }

  if (isType(schema, "number", "integer")) {
    if (Array.isArray(schema.enum) || "const" in schema) return { add, issues };
    if (hasContradiction(schema)) {
      issues.push("下限が上限を超えています。正しい範囲を設定してください。");
      return { add, issues };
    }
    const upper = [schema.maximum, schema.exclusiveMaximum].find(isNumber);
    const lower = [schema.minimum, schema.exclusiveMinimum].find(isNumber);
    if (upper === undefined) {
      const limit = /percent|rate|割引/i.test(name) ? 20 : /amount|price|金額/i.test(name) ? 10000 : 1000;
      if (lower !== undefined && lower >= limit) {
        issues.push(`既存の下限（${lower}）が仮の上限（${limit}）以上のため、上限を自動設定していません。業務に合わせて設定してください。`);
      } else {
        add.maximum = limit;
        if (isNumber(schema.default) && schema.default > limit) {
          issues.push(`default（${schema.default}）が仮の上限（${limit}）を超えています。どちらかを見直してください。`);
        }
      }
    }
    if (lower === undefined) {
      if (upper === undefined || upper > 0) add.minimum = 0;
      else issues.push("上限が0以下のため、下限を自動設定していません。");
    }
    return { add, issues };
  }

  if (isType(schema, "array")) {
    if (!isNumber(schema.maxItems)) {
      if (isNumber(schema.minItems) && schema.minItems > 20) {
        issues.push(`既存の minItems（${schema.minItems}）が仮の上限（20）を超えるため、maxItems を自動設定していません。`);
      } else {
        add.maxItems = 20;
      }
    }
    return { add, issues };
  }

  if (!Array.isArray(schema.enum) && typeof schema.pattern !== "string" && !("const" in schema)) {
    if (URL_PROP.test(name)) {
      const pattern = domainPattern(domains);
      if (pattern) add.pattern = pattern;
      else issues.push("allowed_domains から URL の pattern を作れません。ホスト名（例: api.example.com）で指定してください。");
    } else if (/sql/i.test(name)) {
      add.pattern = "^SELECT [^;]+$";
    } else if (/path/i.test(name)) {
      add.pattern = "^(?!.*\\.\\.)/allowed/.+$";
    } else if (CODE_PROP.test(name)) {
      add.pattern = "^[a-z0-9_-]{1,64}$";
    } else if (/(^|_)id$/i.test(name)) {
      add.pattern = "^[A-Za-z0-9_-]{1,64}$";
    }
  }
  if (isType(schema, "string") && !Array.isArray(schema.enum) && !isNumber(schema.maxLength)) {
    const limit = /(^|_)id$/i.test(name)
      ? 64
      : RECIPIENT_PROP.test(name) || /mail/i.test(name)
        ? 254
        : /body|content|message|text|本文/i.test(name)
          ? 4000
          : URL_PROP.test(name) || CODE_PROP.test(name)
            ? 1000
            : 200;
    if (isNumber(schema.minLength) && schema.minLength > limit) {
      issues.push(`既存の minLength（${schema.minLength}）が仮の上限（${limit}）を超えるため、maxLength を自動設定していません。`);
    } else {
      add.maxLength = limit;
    }
  }
  return { add, issues };
}

const OPTIONAL_NAME = /^(cc|bcc|comment|reason|note|memo|limit|offset|page|sort|order_by)$/i;
const OPTIONAL_TEXT = /任意(?!の)|省略(可|でき)|オプション|optional/i;
const ESSENTIAL_NAME = /(^|_)(id|amount|price|percent|rate|account|mailbox|target)$|金額/i;

/** 欠けると危険な引数（対象ID・宛先・金額・URL・SQL など）だけを必須にする。任意と読める引数は必須にしない。 */
export function inferRequired(properties: Record<string, JsonObject>): string[] {
  const names = Object.keys(properties);
  const candidates = names.filter((name) => {
    const schema = properties[name];
    const optional =
      OPTIONAL_NAME.test(name) ||
      BYPASS_PROP.test(name) ||
      "default" in schema ||
      isType(schema, "null") ||
      schema.nullable === true ||
      (typeof schema.description === "string" && OPTIONAL_TEXT.test(schema.description));
    return !optional;
  });
  const essential = candidates.filter(
    (n) => ESSENTIAL_NAME.test(n) || RECIPIENT_PROP.test(n) || URL_PROP.test(n) || CODE_PROP.test(n),
  );
  if (essential.length) return essential;
  return names.length === 1 ? candidates : [];
}

export const DEFAULT_DOMAIN: Record<OrgKind, string> = {
  municipality: "example.lg.jp",
  smb: "example.co.jp",
  ec: "example.com",
  dev: "example.com",
  general: "example.com",
};
