import { describe, expect, it } from "vitest";
import { hasSecret, markdownText, plainLine, redactDeep, redactSecrets } from "../src/sanitize";
import { parseTools } from "../src/spec";

describe("認証情報のマスキング", () => {
  it.each([
    ["password=hunterXYZ", "hunterXYZ"],
    ["password=hunter2", "hunter2"],
    ["DB_PASSWORD = Abc.12345/xyz+QQ==", "12345"],
    ['{"api_key":"abcDEFghi"}', "abcDEFghi"],
    ["{\\\"api_key\\\":\\\"abc123DEF\\\"}", "abc123DEF"],
    ["'client_secret': 'abc-123-def'", "abc-123-def"],
    ["Authorization: Bearer abc.def-123_456", "def-123"],
    ["token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "c2lnbmF0dXJl"],
    ["値は eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl です", "eyJzdWIiOiIxIn0"],
    ["鍵 abcdefgh12345678.ijklmnop.qrstuvwx12345678 を使う", "ijklmnop"],
    ["パスワード：Ａｂｃ１２３４５", "Ａｂｃ１２３４５"],
    ["ＡＰＩキー＝ｓｋｅｙ１２３４", "ｓｋｅｙ１２３４"],
    ["ﾊﾟｽﾜｰﾄﾞ: abc12345", "abc12345"],
    ["パスワードは「admin」です", "admin"],
    ["暗証番号は 4921 です。", "4921"],
    ["postgres://app:s3cretpw@db.example.com/main", "s3cretpw"],
    ["-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n-----END PRIVATE KEY-----", "MIIEvQIBADAN"],
    ["sk-abcdefgh.ijkl を使う", "ijkl"],
  ])("%s を伏せる", (text, secret) => {
    const masked = redactSecrets(text);
    expect(masked).not.toContain(secret);
    expect(masked).toContain("[REDACTED]");
    expect(hasSecret(text)).toBe(true);
    // 伏せた後の文字列には、もう反応しない。
    expect(redactSecrets(masked)).toBe(masked);
    expect(hasSecret(masked)).toBe(false);
  });

  it.each([
    "APIキー・パスワード・トークンなどの認証情報は、出力・記録・外部送信をしない。",
    "パスワードは8文字以上にする。",
    "パスワードは 2026年に変更した。",
    "token: string",
    '"password": {"type": "string"}',
    "回答は1,000トークンまで。max_tokens: 4000",
    "password: ${DB_PASSWORD}",
    "api_key=<your key>",
    "https://shop.example.com/items/12345678",
  ])("%s は伏せない", (text) => {
    expect(redactSecrets(text)).toBe(text);
  });

  it("オブジェクトの中まで伏せ、制約の数値や構造は変えない", () => {
    const masked = redactDeep({
      description: "password=hunterXYZ を使う",
      properties: { api_key: { type: "string", default: "abcDEFghi", maxLength: 64, examples: ["xyzXYZxyz"] } },
    });
    expect(masked).toEqual({
      description: "password=[REDACTED] を使う",
      properties: { api_key: { type: "string", default: "[REDACTED]", maxLength: 64, examples: ["[REDACTED]"] } },
    });
  });

  it("ツール定義は読み込み時に伏せ、そのことを知らせる", () => {
    const parsed = parseTools([{ name: "x", description: "api_key: abc123DEF を使う" }]);
    expect(JSON.stringify(parsed)).not.toContain("abc123DEF");
    expect(parsed.toolSecretsRedacted).toBe(true);
    expect(parsed.notes.join()).toContain("失効・再発行");
    expect(parseTools("x: password=hunterXYZ").tools[0].description).toBe("password=[REDACTED]");
    expect(parseTools([{ name: "x", description: "普通の説明" }]).toolSecretsRedacted).toBe(false);
  });
});

describe("表示用の無害化", () => {
  it("改行・制御文字を除き、書式記号をエスケープする", () => {
    expect(plainLine("a\r\n\u0000b\u2028c\u202ed")).toBe("a b cd");
    expect(plainLine("あ".repeat(10), 5)).toBe("あああああ…");
    expect(markdownText("# [x](y) `z` | <b>")).toBe("\\# \\[x\\](y) \\`z\\` \\| \\<b\\>");
  });
});
