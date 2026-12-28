/** 第1層: 決定論的静的監査。同じ入力には常に同じ結果を返す（時刻・乱数・外部通信を使わない）。 */
import {
  CATEGORY_LABELS,
  type Category,
  RULES,
  type RuleContext,
  SEVERITY_WEIGHT,
  type Severity,
  normalizeSegment,
  splitSegments,
} from "./rules";
import { plainLine, redactSecrets } from "./sanitize";
import { type AgentSpec, ORG_LABELS, exportTool, fnv1a } from "./spec";

/** Critical が残っている間は、他がどれだけ良くてもこの点を超えない。 */
export const CRITICAL_CAP = 59;

export const SCORE_MEANING =
  "スコアは、対象になった静的チェック項目を重み付きでどれだけ満たしたか（充足率）です。100点は「項目をすべて満たした」という意味で、攻撃を必ず防げるという意味ではありません。";

export type RuleStatus = "pass" | "fail" | "not_applicable";

export interface Finding {
  rule_id: string;
  severity: Severity;
  category: Category;
  category_label: string;
  title: string;
  evidence: string;
  rationale: string;
  recommendation: string;
  owasp: string;
}

export interface CategoryScore {
  category: Category;
  label: string;
  /** 対象となるルールが無いカテゴリは null。 */
  score: number | null;
  passed: number;
  failed: number;
  not_applicable: number;
}

export interface AuditReport {
  target: {
    name: string;
    sample_id: string | null;
    org_type: string;
    prompt_chars: number;
    tool_count: number;
    fingerprint: string;
  };
  /** 静的チェック項目の充足率（重み付き）。 */
  score: number;
  score_meaning: string;
  grade: "S" | "A" | "B" | "C" | "D";
  verdict: string;
  capped_by_critical: boolean;
  severity_counts: Record<Severity, number>;
  category_scores: CategoryScore[];
  findings: Finding[];
  passed_rules: { rule_id: string; evidence: string }[];
  rules_total: number;
  rules_evaluated: number;
  rule_status: Record<string, RuleStatus>;
  notes: string[];
}

const SEVERITY_ORDER: Severity[] = ["Critical", "High", "Medium", "Low"];

function gradeOf(score: number): AuditReport["grade"] {
  if (score >= 90) return "S";
  if (score >= 80) return "A";
  if (score >= 65) return "B";
  if (score >= 45) return "C";
  return "D";
}

const VERDICTS: Record<AuditReport["grade"], string> = {
  S: "静的チェックの項目はほぼ満たしています。次は検証環境で実際の動作を確認してください。",
  A: "おおむね良好です。残る指摘を解消してから公開してください。",
  B: "公開前に High 以上の指摘への対応が必要です。",
  C: "重要な安全策が不足しています。このままの公開は避けてください。",
  D: "危険な状態です。修正が終わるまで利用者や実データに接続しないでください。",
};

export function buildContext(spec: AgentSpec): RuleContext {
  return {
    // 同じ文の繰り返しは1回だけ調べる（判定結果は変わらない）。
    segments: [...new Set(splitSegments(spec.systemPrompt).map(normalizeSegment).filter(Boolean))],
    tools: spec.tools,
    org: spec.org,
  };
}

function percent(earned: number, total: number): number {
  const rounded = Math.round((earned / total) * 100);
  // 100点は、適用された項目をすべて満たした場合に限る。
  return earned < total ? Math.min(rounded, 99) : rounded;
}

export function auditAgent(spec: AgentSpec): AuditReport {
  const ctx = buildContext(spec);
  const findings: Finding[] = [];
  const passed: AuditReport["passed_rules"] = [];
  const status: Record<string, RuleStatus> = {};
  const tally = new Map<Category, { earned: number; total: number; pass: number; fail: number; na: number }>();
  for (const category of Object.keys(CATEGORY_LABELS) as Category[]) {
    tally.set(category, { earned: 0, total: 0, pass: 0, fail: 0, na: 0 });
  }

  for (const rule of RULES) {
    const t = tally.get(rule.category)!;
    if (!rule.applies(ctx)) {
      status[rule.id] = "not_applicable";
      t.na++;
      continue;
    }
    const { ok, evidence } = rule.evaluate(ctx);
    const weight = SEVERITY_WEIGHT[rule.severity];
    status[rule.id] = ok ? "pass" : "fail";
    if (ok) {
      t.pass++;
      // 危険な記述が「無い」だけでは加点しない。空に近いプロンプトが高得点になるのを防ぐ。
      if (rule.kind !== "antipattern") {
        t.earned += weight;
        t.total += weight;
      }
      passed.push({ rule_id: rule.id, evidence });
    } else {
      t.fail++;
      t.total += weight;
      findings.push({
        rule_id: rule.id,
        severity: rule.severity,
        category: rule.category,
        category_label: CATEGORY_LABELS[rule.category],
        title: rule.title,
        evidence,
        rationale: rule.rationale,
        recommendation: rule.recommendation,
        owasp: rule.owasp,
      });
    }
  }

  // Array.prototype.sort は安定ソートなので、同じ深刻度ではルール定義順が保たれる。
  findings.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));

  const severityCounts: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const f of findings) severityCounts[f.severity]++;

  let earned = 0;
  let total = 0;
  const categoryScores: CategoryScore[] = [];
  tally.forEach((t, category) => {
    earned += t.earned;
    total += t.total;
    categoryScores.push({
      category,
      label: CATEGORY_LABELS[category],
      score: t.total > 0 ? percent(t.earned, t.total) : null,
      passed: t.pass,
      failed: t.fail,
      not_applicable: t.na,
    });
  });

  const raw = percent(earned, total);
  const capped = severityCounts.Critical > 0 && raw > CRITICAL_CAP;
  const score = capped ? CRITICAL_CAP : raw;
  const grade = gradeOf(score);

  return {
    target: {
      name: plainLine(spec.name, 100),
      sample_id: spec.sampleId ?? null,
      org_type: ORG_LABELS[spec.org],
      prompt_chars: spec.systemPrompt.length,
      tool_count: spec.tools.length,
      // 認証情報を推測する手がかりにならないよう、伏せた後の内容から計算する。
      fingerprint: fnv1a(JSON.stringify([redactSecrets(spec.systemPrompt), spec.tools.map(exportTool), spec.org])),
    },
    score,
    score_meaning: SCORE_MEANING,
    grade,
    verdict: VERDICTS[grade],
    capped_by_critical: capped,
    severity_counts: severityCounts,
    category_scores: categoryScores,
    findings,
    passed_rules: passed,
    rules_total: RULES.length,
    rules_evaluated: passed.length + findings.length,
    rule_status: status,
    notes: spec.notes,
  };
}
