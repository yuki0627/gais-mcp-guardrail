/**
 * Origin の検証。見知らぬWebサイトが、閲覧者のブラウザ経由で /mcp を呼ぶのを防ぐ。
 * Claude や ChatGPT のバックエンドからの接続には Origin が付かないため、Origin が無い要求は常に許可する。
 */
import type { Env } from "./env";

const TRUSTED_HOSTS = ["claude.ai", "claude.com", "chatgpt.com", "chat.openai.com"];
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function parseOrigin(value: string): URL | null {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

function configuredOrigins(env: Env): string[] {
  return (env.ALLOWED_ORIGINS ?? "")
    .split(",")
    .map((entry) => entry.trim().replace(/\/+$/, "").toLowerCase())
    .filter(Boolean);
}

export function isAllowedOrigin(origin: string, serverOrigin: string, env: Env): boolean {
  if (configuredOrigins(env).includes(origin.trim().replace(/\/+$/, "").toLowerCase())) return true;

  const url = parseOrigin(origin);
  if (!url || (url.protocol !== "https:" && url.protocol !== "http:")) return false;
  if (url.origin === serverOrigin || LOCAL_HOSTS.has(url.hostname)) return true;
  return (
    url.protocol === "https:" &&
    url.port === "" &&
    TRUSTED_HOSTS.some((host) => url.hostname === host || url.hostname.endsWith(`.${host}`))
  );
}

export type OriginCheck = { kind: "none" } | { kind: "allowed"; origin: string } | { kind: "denied" };

export function checkOrigin(request: Request, env: Env): OriginCheck {
  const origin = request.headers.get("Origin");
  if (!origin) return { kind: "none" };
  return isAllowedOrigin(origin, new URL(request.url).origin, env) ? { kind: "allowed", origin } : { kind: "denied" };
}
