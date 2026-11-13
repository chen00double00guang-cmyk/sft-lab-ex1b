export class LatencySamples {
  private readonly values: number[] = [];
  private count = 0;
  observe(ms: number): void {
    if (!Number.isFinite(ms) || ms < 0) return;
    this.count++; if (this.values.length === 128) this.values.shift(); this.values.push(ms);
  }
  snapshot() {
    const sorted = [...this.values].sort((a, b) => a - b), rounded = (value: number) => Math.round(value * 100) / 100;
    return { count: this.count, retained: sorted.length, lastMs: rounded(this.values.at(-1) ?? 0),
      p95Ms: rounded(sorted[Math.max(0, Math.ceil(sorted.length * 0.95) - 1)] ?? 0), maxMs: rounded(sorted.at(-1) ?? 0) };
  }
}
