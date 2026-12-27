use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Dual clock abstraction combining monotonic elapsed time with wall-clock Unix time.
pub trait Clock: Send + Sync {
    /// Returns the current monotonic instant.
    fn monotonic_now(&self) -> Instant;
    /// Returns the current Unix timestamp in seconds.
    fn wall_now(&self) -> i64;
    /// Returns the current Unix timestamp in milliseconds.
    fn wall_now_ms(&self) -> i64 {
        self.wall_now().saturating_mul(1000)
    }
}

/// Production clock backed by `std::time::Instant` and `std::time::SystemTime`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn monotonic_now(&self) -> Instant {
        Instant::now()
    }

    fn wall_now(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn wall_now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}

#[derive(Debug)]
struct MockClockState {
    monotonic: Instant,
    wall: i64,
}

/// Deterministic test clock supporting independent monotonic and wall-clock jumps.
#[derive(Debug)]
pub struct MockClock {
    inner: Mutex<MockClockState>,
}

impl MockClock {
    /// Creates a mock clock anchored at `initial_wall_secs`.
    pub fn new(initial_wall_secs: i64) -> Self {
        Self {
            inner: Mutex::new(MockClockState {
                monotonic: Instant::now(),
                wall: initial_wall_secs,
            }),
        }
    }

    /// Advances only the monotonic clock by `duration`.
    pub fn advance_monotonic(&self, duration: Duration) {
        let mut guard = self.inner.lock().expect("mock clock mutex poisoned");
        guard.monotonic += duration;
    }

    /// Advances only the wall clock by `secs` seconds.
    pub fn advance_wall(&self, secs: i64) {
        let mut guard = self.inner.lock().expect("mock clock mutex poisoned");
        guard.wall = guard.wall.saturating_add(secs);
    }

    /// Advances both clocks together by `duration`.
    pub fn advance_both(&self, duration: Duration) {
        let mut guard = self.inner.lock().expect("mock clock mutex poisoned");
        guard.monotonic += duration;
        guard.wall = guard.wall.saturating_add(duration.as_secs() as i64);
    }

    /// Sets the wall clock to an explicit Unix timestamp in seconds.
    pub fn set_wall(&self, unix_secs: i64) {
        let mut guard = self.inner.lock().expect("mock clock mutex poisoned");
        guard.wall = unix_secs;
    }
}

impl Clock for MockClock {
    fn monotonic_now(&self) -> Instant {
        self.inner
            .lock()
            .expect("mock clock mutex poisoned")
            .monotonic
    }

    fn wall_now(&self) -> i64 {
        self.inner.lock().expect("mock clock mutex poisoned").wall
    }
}
