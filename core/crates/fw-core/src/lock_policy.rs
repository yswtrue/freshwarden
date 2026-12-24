use std::time::Instant;

use crate::clock::Clock;

/// Tracks dual-clock idle expiration so suspend/resume jumps lock immediately.
#[derive(Debug)]
pub struct LockPolicy {
    idle_timeout_secs: u64,
    last_monotonic: Option<Instant>,
    last_wall: Option<i64>,
}

impl LockPolicy {
    /// Creates a new policy that expires when `max(monotonic_elapsed, wall_elapsed) >= idle_timeout_secs`.
    pub fn new(idle_timeout_secs: u64) -> Self {
        Self {
            idle_timeout_secs,
            last_monotonic: None,
            last_wall: None,
        }
    }

    /// Records user/session activity across both clocks.
    pub fn touch(&mut self, clock: &dyn Clock) {
        self.last_monotonic = Some(clock.monotonic_now());
        self.last_wall = Some(clock.wall_now());
    }

    /// Clears recorded timestamps when locking.
    pub fn clear(&mut self) {
        self.last_monotonic = None;
        self.last_wall = None;
    }

    /// Returns `true` when either clock has reached or exceeded the idle timeout.
    pub fn is_expired(&self, clock: &dyn Clock) -> bool {
        let (Some(last_mono), Some(last_wall)) = (self.last_monotonic, self.last_wall) else {
            return false;
        };

        let mono_elapsed = clock
            .monotonic_now()
            .saturating_duration_since(last_mono)
            .as_secs();
        let wall_elapsed = clock.wall_now().saturating_sub(last_wall).max(0) as u64;
        mono_elapsed.max(wall_elapsed) >= self.idle_timeout_secs
    }
}
