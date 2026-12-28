/**
 * Workers AI の呼び出し回数と同時実行数の上限。
 *
 * 同じ isolate の中だけで数えるため、全体の上限ではない（README の「制約」を参照）。
 * 上限に達したら待たせず、呼び出し側がルールベースの推定に切り替える。
 */
export class AiBudget {
  private windowStart = 0;
  private used = 0;
  private active = 0;

  constructor(
    private readonly maxCalls: number,
    private readonly windowMs: number,
    private readonly maxConcurrent: number,
    private readonly now: () => number = Date.now,
  ) {}

  /** 1回分の枠を取る。取れたら true。終わったら必ず release を呼ぶ。 */
  tryAcquire(): boolean {
    const now = this.now();
    if (now - this.windowStart >= this.windowMs) {
      this.windowStart = now;
      this.used = 0;
    }
    if (this.used >= this.maxCalls || this.active >= this.maxConcurrent) return false;
    this.used++;
    this.active++;
    return true;
  }

  release(): void {
    this.active = Math.max(0, this.active - 1);
  }
}
