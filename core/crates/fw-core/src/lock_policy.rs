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
    /// Passing `0` disables idle/sleep auto-lock so the vault only locks on explicit `lock()` or process exit.
    pub fn new(idle_timeout_secs: u64) -> Self {
        Self {
            idle_timeout_secs,
            last_monotonic: None,
            last_wall: None,
        }
    }

    /// Returns the configured idle timeout in seconds (`0` means auto-lock is disabled).
    pub fn idle_timeout_secs(&self) -> u64 {
        self.idle_timeout_secs
    }

    /// Updates the idle timeout in seconds (`0` disables auto-lock).
    pub fn set_idle_timeout_secs(&mut self, idle_timeout_secs: u64) {
        self.idle_timeout_secs = idle_timeout_secs;
    }

    /// Returns the monotonic timestamp of the last recorded session activity, if unlocked.
    pub fn last_monotonic(&self) -> Option<Instant> {
        self.last_monotonic
    }

    /// Returns the wall-clock Unix timestamp (seconds) of the last recorded session activity, if unlocked.
    pub fn last_wall(&self) -> Option<i64> {
        self.last_wall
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
    /// Always returns `false` when `idle_timeout_secs == 0`.
    pub fn is_expired(&self, clock: &dyn Clock) -> bool {
        if self.idle_timeout_secs == 0 {
            return false;
        }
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
