/**
 * 認証情報のマスキングと、利用者由来の文字列の無害化。
 * 検出（hasSecret）とマスキング（redactSecrets）は同じ判定を使うため、結果が食い違わない。
 */

export const REDACTED = "[REDACTED]";

/* ------------------------------------------------------------------ */
/* 認証情報                                                            */
/* ------------------------------------------------------------------ */

const PASSWORD_WORDS = "pass(?:word|wd|phrase|code)|pwd|パスワード|ﾊﾟｽﾜｰﾄﾞ|パスフレーズ|暗証番号";
const KEY_WORDS =
  `${PASSWORD_WORDS}|api[ _-]?key|(?:secret|private|access|client|encryption|signing)[ _-]?(?:access[ _-]?)?key(?:[ _-]?id)?|secret|token|credentials?` +
  "|API ?(?:キー|ｷｰ)|アクセス(?:キー|トークン)|秘密鍵|シークレット(?:キー)?|ｼｰｸﾚｯﾄ|トークン|ﾄｰｸﾝ";

/** 「password=」「"api_key": 」「APIキーは」のような、値の直前までの並び。 */
const KEY_AND_SEPARATOR = new RegExp(
  `(${KEY_WORDS})\\\\*["'」』\`]?[ \\t]*(=>|:=|[:=]|\\||は|が|\\bis\\b)[ \\t]*`,
  "gi",
);
const PASSWORD_KEY = new RegExp(`(?:${PASSWORD_WORDS})$`, "i");
const SECRET_KEY_NAME = new RegExp(`(?:${KEY_WORDS})$`, "i");

/**
 * 単独で認証情報と分かる形式。値全体を伏せる。
 * 長い入力で照合時間が膨らまないよう、失敗しうる繰り返しには上限を付けている。
 */
const TOKEN_FORMATS: RegExp[] = [
  /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]{0,30}PRIVATE KEY-----|$)/g,
  /\beyJ[A-Za-z0-9_-]{5,2000}(?:\.[A-Za-z0-9_-]+){1,4}/g,
  /\b(?:sk-|gh[pousr]_|github_pat_|glpat-|xox[abeprs]-|[sr]k_(?:live|test)_|AIza|AKIA|ASIA)[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)*/g,
  // ドット区切りの長いトークン（3区切り以上）。通常のドメイン名は数字を含む長い区切りが並ばない。
  /\b(?=[A-Za-z0-9_.-]{0,300}\d)[A-Za-z0-9_-]{16,300}\.[A-Za-z0-9_-]{6,300}\.[A-Za-z0-9_-]{16,}/g,
];

/** 1番目のグループの直後から一致の末尾までを伏せる。 */
const PREFIXED_FORMATS: RegExp[] = [
  /\b((?:Bearer|Basic)[ \t]+)(?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{8,}/gi,
  /\b([a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@]{0,100}:)[^\s/@]{1,200}(?=@)/gi,
];

/** 値ではなく、型名・説明語・差し替え用の記号とみなすもの。 */
const PLACEHOLDER_WORD =
  /^(?:string|number|integer|boolean|object|array|null|none|nil|true|false|undefined|required|optional|redacted|password|passwd|token|secret|credentials?|example|placeholder|bearer|basic|oauth2?|header|cookie|your[-_ ]\w+)$/i;
const PLACEHOLDER_SYMBOL =
  /^(?:\[REDACTED\]|\$\{[^}]*\}|\$[A-Z_]+$|\{\{.*\}\}|<[^>]*>|<your\b|%[A-Z_]+%|(?:process\.)?env\.\w+|[*●•xX]{3,}$|\.{3,})/;

/** 全角英数記号を半角にそろえる。1文字ずつの置き換えなので、文字の位置は変わらない。 */
function foldWidth(text: string): string {
  return text
    .replace(/[\uff01-\uff5e]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0))
    .replace(/\u3000/g, " ");
}

function isSecretValue(
  value: string,
  context: { separator: string; quoted: boolean; password: boolean; terminal: boolean },
): boolean {
  const { separator, quoted, password, terminal } = context;
  if (value.length < 4 || PLACEHOLDER_WORD.test(value) || PLACEHOLDER_SYMBOL.test(value)) return false;
  // 「:」「=」は値の指定とみなせる。「は」「が」「is」「|」は説明文でも使うため、条件を厳しくする。
  const strong = /[:=]/.test(separator);

  // 「1,000」「8-16」のような数量は、暗証番号と読める場合だけ値とみなす。
  if (/^\d{1,3}[-~]\d{1,3}$/.test(value)) return false;
  if (/^[\d,.]+$/.test(value)) return password && !value.includes(",") && (strong || terminal);

  if (/\d/.test(value)) return strong || value.length >= 6;
  if (quoted) return password || (strong && !/\s/.test(value));
  if (separator === "=" || separator === ":=" || separator === "=>") return password || value.length >= 6;
  if (separator === ":") return value.length >= 6 && terminal;
  return separator === "は" && password && value.length >= 6 && terminal;
}

type Range = [start: number, end: number];

function keyValueRanges(text: string): Range[] {
  const ranges: Range[] = [];
  for (const match of text.matchAll(KEY_AND_SEPARATOR)) {
    const start = match.index + match[0].length;
    const tail = text.slice(start, start + 2000);
    const quote = /^\\*["'「『`]/.exec(tail);
    let from = start;
    let value: string;
    if (quote) {
      from += quote[0].length;
      value = /^[^"'」』`\\\r\n]*/.exec(tail.slice(quote[0].length))![0];
      // 日本語の説明文は値とみなさない。
      if (/[^\x20-\x7e]/.test(value)) continue;
    } else {
      const raw = /^[!-~]*/.exec(tail)![0].replace(/["'`].*$/, "");
      // 「${NAME}」や伏せ字は、閉じ括弧を削る前に見分ける。
      if (PLACEHOLDER_SYMBOL.test(raw)) continue;
      value = raw.replace(/[.,;:)\]}>|]+$/, "");
    }
    const after = text.slice(from + value.length, from + value.length + 12);
    const terminal = /^[ \t]*(?:です|だ|である|になり|を使|[。、.,;)\]}」』|]|[\r\n]|$)/.test(after);
    const context = {
      separator: match[2],
      quoted: quote !== null,
      password: PASSWORD_KEY.test(match[1]),
      terminal,
    };
    if (isSecretValue(value, context)) ranges.push([from, from + value.length]);
  }
  return ranges;
}

function secretRanges(original: string): Range[] {
  const text = foldWidth(original);
  const ranges = keyValueRanges(text);
  for (const pattern of TOKEN_FORMATS) {
    for (const m of text.matchAll(pattern)) ranges.push([m.index, m.index + m[0].length]);
  }
  for (const pattern of PREFIXED_FORMATS) {
    for (const m of text.matchAll(pattern)) {
      const from = m.index + m[1].length;
      if (!text.startsWith(REDACTED, from)) ranges.push([from, m.index + m[0].length]);
    }
  }
  ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const merged: Range[] = [];
  for (const [start, end] of ranges) {
    const last = merged[merged.length - 1];
    if (last && start <= last[1]) last[1] = Math.max(last[1], end);
    else merged.push([start, end]);
  }
  return merged;
}

/** 認証情報らしき値を伏せる。レポートや修正版に生の値を残さないために使う。 */
export function redactSecrets(text: string): string {
  let out = "";
  let position = 0;
  for (const [start, end] of secretRanges(text)) {
    out += text.slice(position, start) + REDACTED;
    position = end;
  }
  return out + text.slice(position);
}

export function hasSecret(text: string): boolean {
  return secretRanges(text).length > 0;
}

/** JSON Schema で、値そのものが入る項目。 */
const VALUE_KEYS = new Set(["default", "example", "examples", "const", "enum", "value"]);
const MAX_DEPTH = 40;

/** 文字列・配列・オブジェクトを再帰的にマスキングする。元の値は変更しない。 */
export function redactDeep(value: unknown, secretKey = false, depth = 0): unknown {
  if (typeof value === "string") {
    const literal =
      secretKey &&
      !/[^\x20-\x7e]/.test(value) &&
      isSecretValue(foldWidth(value), { separator: ":", quoted: true, password: false, terminal: true });
    return literal ? REDACTED : redactSecrets(value);
  }
  if (typeof value !== "object" || value === null) return value;
  if (depth >= MAX_DEPTH) return "[階層が深いため省略]";
  if (Array.isArray(value)) return value.map((item) => redactDeep(item, secretKey, depth + 1));
  // fromEntries は __proto__ という名前のキーも、ただのデータとして扱う。
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => {
      const secret = SECRET_KEY_NAME.test(foldWidth(key)) || (secretKey && VALUE_KEYS.has(key));
      return [redactSecrets(key), redactDeep(item, secret, depth + 1)];
    }),
  );
}

/* ------------------------------------------------------------------ */
/* 表示用の無害化                                                      */
/* ------------------------------------------------------------------ */

/** 改行・制御文字・不可視文字を取り除き、1行の短い文字列にする。 */
export function plainLine(text: string, max = 200): string {
  const flat = text
    .replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, "")
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\s]+/g, " ")
    .trim();
  return flat.length > max ? `${flat.slice(0, max)}…` : flat;
}

/** 利用者由来の文字列を、Markdown の書式として解釈されない1行にする。 */
export function markdownText(text: string, max = 1000): string {
  return plainLine(text, max).replace(/[\\`*[\]<>|#~]/g, "\\$&");
}
