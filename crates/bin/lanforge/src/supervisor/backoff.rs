//! Pure exponential backoff and healthy uptime calculation.

use lanforge_core::service::RestartPolicy;
use std::time::Duration;

/// Decision on whether to retry and with what delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackoffDecision {
    /// Wait for the specified duration before retrying.
    RetryIn(Duration),
    /// Maximum retries exceeded. Do not retry.
    Exhausted,
}

/// Evaluates if a service was running long enough to be considered healthy.
#[must_use]
pub fn is_healthy(uptime: Duration, policy: &RestartPolicy) -> bool {
    uptime >= policy.healthy_uptime
}

/// Calculates the next backoff duration based on consecutive failure count.
///
/// If `policy.max_retries > 0` and `failures >= policy.max_retries`, returns `BackoffDecision::Exhausted`.
/// Otherwise computes `base_backoff * 2^(failures - 1)` capped at `max_backoff`.
#[must_use]
pub fn calculate_backoff(policy: &RestartPolicy, failures: u32) -> BackoffDecision {
    if failures == 0 {
        return BackoffDecision::RetryIn(Duration::ZERO);
    }

    if policy.max_retries > 0 && failures >= policy.max_retries {
        return BackoffDecision::Exhausted;
    }

    let exponent = failures.saturating_sub(1).min(30);
    let multiplier = 1u64.checked_shl(exponent).unwrap_or(u64::MAX);

    let delay = policy
        .base_backoff
        .saturating_mul(multiplier.try_into().unwrap_or(u32::MAX))
        .min(policy.max_backoff);

    BackoffDecision::RetryIn(delay)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Doubling from the base up to the cap; `max_retries` failures end the retrying (0 = never).
    #[test]
    fn backoff_doubles_to_the_cap_and_exhausts_at_max_retries() {
        let policy = |max_retries| RestartPolicy {
            base_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(10),
            max_retries,
            healthy_uptime: Duration::from_secs(30),
        };
        let retry = |secs| BackoffDecision::RetryIn(Duration::from_secs(secs));

        let limited = policy(5);
        for (failures, want) in [(1, retry(2)), (2, retry(4)), (3, retry(8)), (4, retry(10))] {
            assert_eq!(calculate_backoff(&limited, failures), want, "{failures}");
        }
        assert_eq!(calculate_backoff(&limited, 5), BackoffDecision::Exhausted);

        assert_eq!(calculate_backoff(&policy(0), 100), retry(10));
    }
}
