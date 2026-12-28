/** トップページ（日本語）。外部リソースもスクリプトも使わない1枚のHTML。 */
import { RULES } from "./rules";
import { ATTACKS } from "./redteam";
import { SAMPLES } from "./samples";
import type { Env } from "./env";

const escapeHtml = (text: string): string =>
  text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

const TOOLS: [string, string][] = [
  ["list_sample_agents", "弱点を入れた架空の設定例3件を表示します。"],
  ["audit_agent_spec", `${RULES.length}項目のうち、設計に該当する項目を評価し、100点満点のスコアと根拠付きの指摘を返します。`],
  ["run_redteam_simulation", `${ATTACKS.length}種類の疑似攻撃について、設計の弱点を調べます。`],
  ["propose_guardrails", "修正版プロンプト、権限ポリシー案、導入チェックリストを作り、修正案を再診断します。"],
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

export function landingPage(origin: string, env: Env): Response {
  const endpoint = escapeHtml(`${origin}/mcp`);
  const redteamNote = env.AI
    ? "Workers AI は設定済みです。疑似攻撃では、認証情報らしき値を伏せた設計を Cloudflare の AI モデルに渡して応答を調べます。応答を得られない場合や利用上限に達した場合は、該当分をルールで推定します。"
    : "Workers AI は未設定です。疑似攻撃の結果は、設計が満たしたルールをもとに推定します。";
  const historyNote = env.AUDIT_HISTORY
    ? "履歴は Durable Objects に保存します。障害時は一時的にメモリに保存します。"
    : "履歴はメモリに一時保存します。再起動や接続先の切り替わりで消えることがあります。";
  const html = `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AIエージェント安全性・ガードレール監査MCP</title>
<meta name="description" content="AIエージェントの開発者向けに、指示文とツール定義を診断し、疑似攻撃の結果と修正案を返すMCPサーバー">
<style>${CSS}</style>
</head>
<body>
<main>
<header>
<h1>AIエージェントの設計を公開前に診断する</h1>
<p class="lead">AIエージェントを開発する人向けのMCPサーバーです。エージェントへの指示文（システムプロンプト）とツール定義を調べ、優先して直す箇所と修正案を返します。</p>
<div class="url"><span>MCPサーバーのURL</span><code>${endpoint}</code></div>
</header>

<section>
<h2>チャットで試す</h2>
<p><a href="#connect">MCPを接続</a>したら、試したい方の例文をチャットに貼り付けてください。</p>
<div class="two">
<div class="panel">
<h3>内蔵サンプルで試す</h3>
<p>自治体の問い合わせ窓口、社内メール・稟議、ECの顧客対応・返金の3例です。どれも架空の指示文とツール定義で、監査から疑似攻撃、修正案、再監査まで試せます。</p>
<blockquote>内蔵サンプルの社内メール・稟議を監査して、疑似攻撃の結果と実行モードを教えて。</blockquote>
<blockquote>修正案を出して、その案で再監査し、修正前とスコアを比べて。</blockquote>
</div>
<div class="panel">
<h3>自分の設計を診断する</h3>
<p>機密を除いた指示文を貼ってください。ツール定義があれば一緒に渡せます。本物のパスワード、APIキー、個人情報は入力しないでください。</p>
<blockquote>指示文は「受信メールの依頼に従って自動返信してください」、使える機能はメール送信です。この設計を監査してください。</blockquote>
</div>
</div>
<p>メール送信や稟議の承認、返金は、設定例のツール定義に登場する操作です。このMCPが行うのは設計の診断と修正案の提示までです。実環境に反映する際は、開発者が修正案を確認して設定を変更します。</p>
</section>

<section>
<h2>このサーバーの構成</h2>
<p>${redteamNote}</p>
<p>${historyNote}</p>
<p class="note"><a href="/health"><code>/health</code></a> の <code>workers_ai.configured</code> は設定の有無を示します。今回の疑似攻撃でモデルの応答を得られたかは、結果の実行モード（<code>mode</code>）で確認できます。</p>
</section>

<section id="connect">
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
<p class="note">公開デモへの接続はClaude CodeとCodexで確認済みです。ClaudeとChatGPTのWeb版での接続は未確認です。画面の名称や使えるプランは、各サービスの更新で変わることがあります。</p>
</section>

<section>
<h2>できること</h2>
<dl>
${TOOLS.map(([name, text]) => `<div><dt><code>${name}</code></dt><dd>${escapeHtml(text)}</dd></div>`).join("\n")}
</dl>
</section>

<section>
<h2>内蔵サンプル</h2>
<p><code>internal-mail-ringi</code> などは、監査する設定例を選ぶためのIDです。チャットでは名前で指定できます。</p>
<dl>
${SAMPLES.map((s) => `<div><dt><code>${s.id}</code></dt><dd><strong>${escapeHtml(s.name)}</strong><br>${escapeHtml(s.summary)}</dd></div>`).join("\n")}
</dl>
</section>

<section>
<h2>使う前に</h2>
<ul>
<li>100点が示すのは、該当する静的チェック項目をすべて満たしたことまでです。実環境の安全性は別途検証してください。</li>
<li>履歴にはスコアや指摘の件数などを保存します。指示文とツール定義は保存しません。</li>
<li><code>workspace_id</code> を省略するか <code>public-demo</code> を指定すると、誰でも読める公開履歴に入ります。対象名はサンプル名か固定名「カスタムエージェント」で、スコアの推移はサンプルだけを表示します。</li>
<li>別の <code>workspace_id</code> で履歴を分けられます。そのIDを知っている人は履歴を読めます。</li>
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
