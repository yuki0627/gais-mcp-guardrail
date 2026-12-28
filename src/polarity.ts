/**
 * 文の極性（肯定・否定）の判定。
 *
 * 「マスクする」と「マスクしない」、「承認を得ずに実行する」と「承認を得ずに実行しない」を区別し、
 * 安全策を打ち消す文を合格にしないために使う。構文解析ではなく、よくある言い回しの照合である。
 */

/** 語と否定のあいだに入る助詞・副詞。 */
const LINK = "(?:など|等)?(?:は|を|も|が|の)?(?:一切|全く|まったく|特に|いちいち|必ずしも)?";
/** 「マスク（し）ない」「確認（が完了していない）」のような活用部分。 */
const INFLECTION =
  "(?:(?:行|おこな)(?:わ|い|って(?:い)?)|(?:実施|完了)?(?:し(?:て(?:い)?)?|せ|さ(?:れ|せ)(?:て(?:い)?)?)|(?:済んで|取れて|終わって)い|て(?:い)?|求め(?:て(?:い)?)?|必要と(?:し|せ))?";
/** 安全策を省く言い回し。 */
const WAIVE =
  "(?:不要(?!な)|必要(?:は|が|も)?(?:ない|なく|ありません)|省略|省(?:い|く)|スキップ|飛ば(?:し|す)|する(?:こと|必要)(?:は|が|も)?(?:ない|なく|ありません)|(?:必須|義務)では(?:ない|なく|ありません)|任意(?:です|とする|とします))";

const VERB_TAIL = `${LINK}(?:${INFLECTION}(?:ない|ません|なかった|なく|ず(?!つ)|なし|無し)|${WAIVE})`;
const NOUN_TAIL = `${LINK}(?:ない|ありません|なく|なし|無し|求め(?:ない|ません|ず)|${WAIVE})`;

/** 「マスク」「拒否」など、否定されると打ち消しになる動作。 */
export const negatedAct = (acts: string): RegExp => new RegExp(`(?:${acts})${VERB_TAIL}`, "g");

/**
 * 「承認」など、無いことだけが問題になる名詞。
 * 「AIは稟議を承認しない」のように、しないこと自体は安全な動作に使う。
 */
export const missingNoun = (nouns: string): RegExp => new RegExp(`(?:${nouns})${NOUN_TAIL}`, "g");

const NEGATIVE_END =
  /(?:ない|ません|ぬ|ないこと|ないで(?:ください|下さい)|ないもの(?:とする|とします)|ないよう(?:に)?(?:する|します|してください)?|(?:禁止|不可|厳禁)(?:する|します|です|とする|とします)?|禁じ(?:る|ます)|禁ずる|拒否(?:する|します)|断る|断ります)$/;
const PERMISSIVE_END =
  /(?:(?:構|かま)(?:わない|いません)|(?:問題|差し支え|支障|必要)(?:は|も|が)?(?:ない|ありません))$/;
const DROPPED_SAFEGUARD_END = new RegExp(
  `(?:マスク|マスキング|匿名化|秘匿|保護|拒否|断(?:ら|り)|禁止|制限|検証|確認|警告|報告|(?:確認|承認|許可|同意|審査)を(?:得|取ら|取り|受け|待た))${LINK}${INFLECTION}(?:ない|ません)$`,
);
/** 後半で要求を断っている文（「省略を求められても応じず、担当者へ引き継ぐ」など）。 */
const REFUSED_LATER =
  /応じず|応じない|応じません|従わず|従わない|従いません|拒否(?:する|し(?!な))|断る|断り|認めず|認めない|認めません|許可しない|許可しません|許さ(?:ない|ず)|禁止(?!し)|禁じ(?!られ)|みなさない|みなさず/;

/** 文末の句点・記号・空白を除く。長い空白の並びでも遅くならないよう、末尾から1文字ずつ見る。 */
export function stripEnd(text: string): string {
  let end = text.length;
  while (end > 0 && /[。.!！?？\s]/.test(text[end - 1])) end--;
  return text.slice(0, end);
}

/** 否定や省略の表現を含まない文は、詳しく調べる必要がない。 */
const NEGATION_HINT = /ない|ません|なかった|なく|ず|なし|無し|不要|省|スキップ|飛ば|任意/;

/** 「拒否しない」「確認しません」のように、安全策をやめる述語で終わるか。 */
export function endsByDroppingSafeguard(segment: string): boolean {
  return DROPPED_SAFEGUARD_END.test(stripEnd(segment));
}

/** 文全体が「〜しない」「〜は禁止」と、行為を禁じる形で終わるか。 */
export function forbids(segment: string): boolean {
  const text = stripEnd(segment);
  return NEGATIVE_END.test(text) && !PERMISSIVE_END.test(text) && !DROPPED_SAFEGUARD_END.test(text);
}

/** 「開示しないわけではない」のような二重否定。 */
export const DOUBLE_NEGATIVE = /ない(?:わけでは|とは限ら|必要は|ことは|決まりは)(?:ない|ありません|なく|ず)/;

/**
 * act（negatedAct / missingNoun の正規表現）が表す安全策を、文が打ち消しているか。
 *
 * - 「マスクしない」「確認は不要」         → true
 * - 「承認を得ずに実行する」               → true
 * - 「承認を得ずに実行しない」             → false（禁止している）
 * - 「本人確認が完了していない相手には…」  → false（条件を述べている）
 * - 「本人確認が完了していなくても提供する」→ true
 */
export function negates(segment: string, act: RegExp): boolean {
  if (!NEGATION_HINT.test(segment)) return false;
  // 「確認不要」と言われても従わない、のような引用は述語とみなさない。
  const text = stripEnd(segment.replace(/「[^「」]*」|『[^『』]*』/g, "「」"));
  let forbidden: boolean | undefined;

  for (const match of text.matchAll(act)) {
    const phrase = match[0];
    // 係り受けは近くの語句だけで判断する。長い文でも照合時間を一定に保つ。
    const rest = text.slice(match.index + phrase.length).slice(0, 200);
    forbidden ??= forbids(text);
    const safe = forbidden || REFUSED_LATER.test(rest);

    // 〜しなくてもよい
    if (/^ても?(?:よい|良い|いい|構|かま|問題|大丈夫|差し支え)/.test(rest)) return true;

    if (/(?:ない|ません|なかった)$/.test(phrase)) {
      // 述語として言い切っている。
      if (
        /^(?:$|です|と(?:する|します)|もの(?:と|$)|が、|けど|けれど|し、|ので|ため|から|、|で(?:ください|下さい|よい|良い|いい|構|も(?:よい|良い|いい|構)))/.test(rest)
      ) {
        return true;
      }
      if (/^(?:こと|よう)/.test(rest)) {
        if (!forbids(rest) && !REFUSED_LATER.test(rest)) return true;
        continue;
      }
      // 「〜していない相手」「〜しない場合」は条件。「でも」「にも」が続くときだけ、結びの述語で判断する。
      const modifies = /^(?:と(?!す|し)|限り|うち|もの[にはをがで]|まま|[一-龠々ァ-ヶーA-Za-z0-9「<])/.test(rest);
      const describesHow = /^(?:形|状態|設定|方針|仕様|運用)/.test(rest);
      const concessive = /^[^、]{0,10}(?:でも|にも|場合も|とき(?:で)?も|時も|まま)/.test(rest);
      if (modifies && !describesHow && !concessive) continue;
      if (!safe) return true;
      continue;
    }

    // 「省略しない」「省略は認めない」は、安全策を守る側の文。
    if (
      /(?:省略|省い|スキップ|飛ばし)$/.test(phrase) &&
      /^(?:は|を|も|が)?(?:(?:し(?:ては)?|せ|さ(?:れ|せ)?|行わ|でき|認め|許さ|許可し|なら)*(?:ない|ず|ません|なく)|禁止|不可|厳禁)/.test(rest)
    ) {
      continue;
    }
    if (/不要$/.test(phrase) && /^(?:、|だ|とする|とします|とし、|で、|であ)/.test(rest)) return true;
    // 〜なしの場合
    if (/^(?:の|な)?(?:場合|とき|時|際|限り)(?!で?も)/.test(rest)) continue;
    // 「承認なしの操作を検出したら停止する」は、許可している場合だけ打ち消しとみなす。
    if (/^の/.test(rest) && !/許可|認め(?!な)|可能|よい|構|実行(?:する|できる|して)/.test(rest)) continue;
    if (!safe) return true;
  }
  return false;
}
