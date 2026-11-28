/*

    security/edge/ratelimit.ts
    Bounded fixed-window traffic & auth-failure throttling

*/

// Limiter

export class RateWindow {
    private readonly Buckets = new Map<string, { Count: number; ResetAt: number }>();

    public constructor(
        private readonly Max: number,
        private readonly WindowMs: number,
        private readonly MaxBuckets = 10_000
    ) {}

    public Consume(Key: string): boolean {
        const Now = Date.now();
        let Bucket = this.Buckets.get(Key);

        if (!Bucket || Now >= Bucket.ResetAt) {
            if (Bucket) {
                this.Buckets.delete(Key);
            } else if (this.Buckets.size >= this.MaxBuckets) {
                // Evict oldest bucket in insertion order to bound memory usage
                const Oldest = this.Buckets.keys().next().value;
                if (Oldest !== undefined) this.Buckets.delete(Oldest);
            }

            Bucket = { Count: 0, ResetAt: Now + this.WindowMs };
            this.Buckets.set(Key, Bucket);
        }

        Bucket.Count++;
        return Bucket.Count <= this.Max;
    }

    public IsLimited(Key: string): boolean {
        const Bucket = this.Buckets.get(Key);
        if (!Bucket) return false;
        if (Date.now() >= Bucket.ResetAt) {
            this.Buckets.delete(Key);
            return false;
        }
        return Bucket.Count >= this.Max;
    }
}

// Auth failure throttling

const AuthFailLimiter = new RateWindow(20, 60_000);

export function IsAuthBlocked(Ip: string): boolean {
    return AuthFailLimiter.IsLimited(Ip);
}

export function RecordAuthFailure(Ip: string): void {
    AuthFailLimiter.Consume(Ip);
}

// End
