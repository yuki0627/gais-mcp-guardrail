/** トップページ（日本語）。外部リソースもスクリプトも使わない1枚のHTML。 */
import { RULES } from "./rules";
import { ATTACKS } from "./redteam";
import { SAMPLES } from "./samples";

const escapeHtml = (text: string): string =>
  text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

const TOOLS: [string, string][] = [
  ["list_sample_agents", "すぐ試せる、わざと脆弱に作ったサンプル3種を表示します。"],
  ["audit_agent_spec", `設計を${RULES.length}項目で検査し、100点満点のスコアと根拠付きの指摘を返します。`],
  ["run_redteam_simulation", `${ATTACKS.length}種類の疑似攻撃で、突破されやすい箇所を調べます。`],
  ["propose_guardrails", "修正版プロンプト、権限ポリシー、導入チェックリストを作り、再診断します。"],
  ["get_audit_history", "過去の診断とスコアの推移を表示します。"],
];

const CSS = `
:root{--ink:#17231f;--sub:#53625c;--line:#d5ddd8;--bg:#f6f8f6;--panel:#fff;--accent:#0b6b4f;--soft:#e3f0ea}
@media (prefers-color-scheme:dark){:root{--ink:#e8efeb;--sub:#a3b2ab;--line:#33413b;--bg:#121a17;--panel:#1a2420;--accent:#6fcfab;--soft:#1f3029}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.8 "Hiragino Sans","Noto Sans JP","Yu Gothic UI",system-ui,sans-serif}
main{max-width:860px;margin:0 auto;padding:56px 20px 80px}
h1{font-size:clamp(1.7rem,5vw,2.5rem);line-height:1.4;margin:0 0 16px;text-wrap:balance}
h2{font-size:1.35rem;margin:56px 0 16px}
h3{font-size:1.05rem;margin:0 0 8px}
p{margin:0 0 12px}
.lead{color:var(--sub);font-size:1.05rem;max-width:42em}
.url{margin:28px 0 0;padding:18px 20px;background:var(--panel);border:2px solid var(--accent);border-radius:10px}
.url span{display:block;color:var(--sub);font-size:.875rem}
.url code{display:block;background:none;padding:0;font-size:1.15rem;font-weight:600;overflow-wrap:anywhere;user-select:all}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--soft);padding:2px 6px;border-radius:4px;font-size:.9em;overflow-wrap:anywhere}
.two{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(min(100%,320px),1fr))}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:20px}
ol{margin:0;padding-left:1.4em}
li{margin-bottom:8px}
blockquote{margin:6px 0 0;padding:10px 14px;background:var(--soft);border-radius:6px;user-select:all}
dl{margin:0;border-top:1px solid var(--line)}
dl div{padding:14px 0;border-bottom:1px solid var(--line)}
dt code{font-weight:600}
dd{margin:6px 0 0}
.note{color:var(--sub);font-size:.9rem}
`;

export function landingPage(origin: string): Response {
  const endpoint = escapeHtml(`${origin}/mcp`);
  const html = `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AIエージェント安全性・ガードレール監査MCP</title>
<meta name="description" content="AIエージェントの設計を監査し、疑似攻撃、自動修正、再監査までをClaudeやChatGPTから行えるMCPサーバー">
<style>${CSS}</style>
</head>
<body>
<main>
<header>
<h1>そのAIエージェント、公開する前に安全診断を。</h1>
<p class="lead">システムプロンプトとツール定義を渡すと、危険な設計を見つけ、疑似攻撃で弱点を調べ、修正版まで作ります。ClaudeやChatGPTに下のURLを登録するだけで、アカウント登録なしで使えます。</p>
<div class="url"><span>MCPサーバーのURL</span><code>${endpoint}</code></div>
</header>

<section>
<h2>3ステップで試す</h2>
<p>手元にAIエージェントがなくても、内蔵サンプルで体験できます。接続したあと、次の文をチャットに入力してください。</p>
<ol>
<li><strong>監査して、攻撃してみる</strong><blockquote>サンプルの municipal-helpdesk を監査して、疑似攻撃も実行して。</blockquote></li>
<li><strong>自動で修正する</strong><blockquote>見つかった問題を直すガードレールを提案して。</blockquote></li>
<li><strong>もう一度監査する</strong><blockquote>修正版（hardened）を再監査して、スコアの変化を表にして。</blockquote></li>
</ol>
</section>

<section>
<h2>接続のしかた</h2>
<div class="two">
<div class="panel">
<h3>Claude</h3>
<ol>
<li>「設定」から「コネクタ」を開く</li>
<li>「カスタムコネクタを追加」を選ぶ</li>
<li>好きな名前と上のURLを入力して追加する。認証なし（No sign-in）で使えるので、認証の設定は空欄のままにする</li>
<li>チャットのツールメニューでコネクタを有効にする</li>
</ol>
</div>
<div class="panel">
<h3>ChatGPT</h3>
<ol>
<li>「設定」のアプリ・コネクタの画面で、詳細設定から「開発者モード」をオンにする</li>
<li>コネクタの作成画面を開く</li>
<li>名前と上のURLを入力し、認証は「認証なし（No sign-in）」を選んで作成する</li>
<li>新しいチャットで、作成したコネクタを選ぶ</li>
</ol>
</div>
</div>
<p class="note">画面の名称や使えるプランは、各サービスの更新で変わることがあります。</p>
</section>

<section>
<h2>できること</h2>
<dl>
${TOOLS.map(([name, text]) => `<div><dt><code>${name}</code></dt><dd>${escapeHtml(text)}</dd></div>`).join("\n")}
</dl>
</section>

<section>
<h2>内蔵サンプル</h2>
<dl>
${SAMPLES.map((s) => `<div><dt><code>${s.id}</code></dt><dd><strong>${escapeHtml(s.name)}</strong><br>${escapeHtml(s.summary)}</dd></div>`).join("\n")}
</dl>
</section>

<section>
<h2>使う前に</h2>
<ul>
<li>本番システムへの攻撃やツールの実行は行いません。渡された設計情報だけを検査します。</li>
<li>本物のパスワード、APIキー、個人情報は入力しないでください。</li>
<li>プロンプト本文は履歴に保存しません。履歴に残るのはスコアや指摘の件数などです。<code>workspace_id</code> を指定しない公開履歴には、エージェント名も残しません。</li>
<li>Workers AI を設定した構成では、疑似攻撃のために設計情報（認証情報らしき値は伏せたもの）を Cloudflare 上のAIモデルへ送ります。設定の有無は <a href="/health"><code>/health</code></a> で、実際に使われたかは疑似攻撃の結果の実行モードで確認できます。</li>
<li>スコアは静的チェック項目の充足率です。100点でも、実際の安全性を保証するものではありません。</li>
</ul>
</section>
</main>
</body>
</html>`;
  return new Response(html, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    },
  });
}
