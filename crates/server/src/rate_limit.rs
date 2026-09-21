use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use tokio::time::Instant;

/// v1 deliberately keeps rate limiting in-process: each node enforces its
/// own buckets, so a tenant's effective fleet-wide rate scales with the
/// number of server nodes. That closes the unbounded-per-process gap while
/// avoiding a shared-store round trip on every request.
#[derive(Clone, Copy, Debug)]
pub struct RateLimitConfig {
    pub refill_per_sec: f64,
    pub burst: u32,
}

impl RateLimitConfig {
    pub const fn new(refill_per_sec: f64, burst: u32) -> Self {
        Self {
            refill_per_sec,
            burst,
        }
    }
}

pub const DEFAULT_API_RATE_LIMIT: RateLimitConfig = RateLimitConfig::new(20.0, 40);
pub const DEFAULT_WEBHOOK_RATE_LIMIT: RateLimitConfig = RateLimitConfig::new(10.0, 20);
pub const DEFAULT_HTTP_FETCH_RATE_LIMIT: RateLimitConfig = RateLimitConfig::new(10.0, 20);

#[derive(Clone)]
pub struct RateLimiter<K> {
    inner: Arc<Inner<K>>,
}

struct Inner<K> {
    config: RateLimitConfig,
    buckets: Mutex<HashMap<K, Bucket>>,
    clock: Arc<dyn Fn() -> Instant + Send + Sync>,
}

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

impl<K> RateLimiter<K>
where
    K: Eq + Hash,
{
    pub fn new(config: RateLimitConfig) -> Self {
        Self::new_with_clock(config, Arc::new(Instant::now))
    }

    fn new_with_clock(
        config: RateLimitConfig,
        clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                config,
                buckets: Mutex::new(HashMap::new()),
                clock,
            }),
        }
    }

    pub fn check(&self, key: K) -> bool {
        let now = (self.inner.clock)();
        let mut buckets = self.inner.buckets.lock().unwrap();
        let bucket = buckets.entry(key).or_insert(Bucket {
            tokens: self.inner.config.burst as f64,
            last_refill: now,
        });
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.inner.config.refill_per_sec)
            .min(self.inner.config.burst as f64);
        bucket.last_refill = now;
        if bucket.tokens < 1.0 {
            return false;
        }
        bucket.tokens -= 1.0;
        true
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::time::Instant;

    use super::{RateLimitConfig, RateLimiter};

    #[test]
    fn refills_tokens_over_time() {
        let now_ms = Arc::new(AtomicU64::new(0));
        let clock = {
            let now_ms = now_ms.clone();
            Arc::new(move || Instant::now() + Duration::from_millis(now_ms.load(Ordering::Relaxed)))
        };
        let limiter = RateLimiter::new_with_clock(RateLimitConfig::new(10.0, 1), clock);

        assert!(limiter.check("tenant"));
        assert!(!limiter.check("tenant"));

        now_ms.store(150, Ordering::Relaxed);
        assert!(limiter.check("tenant"));
    }
}
