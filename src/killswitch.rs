//! Double-Escape hardware kill-switch state machine.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct KillSwitch {
    tripped: Arc<AtomicBool>,
    last_esc: Arc<Mutex<Option<Instant>>>,
    window: Duration,
}

impl KillSwitch {
    pub fn new(window_ms: u64) -> Self {
        Self {
            tripped: Arc::new(AtomicBool::new(false)),
            last_esc: Arc::new(Mutex::new(None)),
            window: Duration::from_millis(window_ms),
        }
    }

    /// Record an Escape keypress; two presses within `window` permanently trip the switch.
    pub fn record_escape(&self, now: Instant) -> bool {
        let mut guard = self.last_esc.lock().unwrap();
        if let Some(prev) = *guard {
            if now.duration_since(prev) <= self.window {
                self.tripped.store(true, Ordering::SeqCst);
                *guard = None;
                return true;
            }
        }
        *guard = Some(now);
        self.is_tripped()
    }

    pub fn trip(&self) {
        self.tripped.store(true, Ordering::SeqCst);
    }

    pub fn reset(&self) {
        self.tripped.store(false, Ordering::SeqCst);
        *self.last_esc.lock().unwrap() = None;
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_esc_within_window_trips_killswitch() {
        let ks = KillSwitch::new(800);
        let t0 = Instant::now();
        assert!(!ks.record_escape(t0));
        assert!(!ks.is_tripped());
        // Outside window does not trip
        let t1 = t0 + Duration::from_millis(1200);
        assert!(!ks.record_escape(t1));
        assert!(!ks.is_tripped());
        // Second press within 800ms trips
        let t2 = t1 + Duration::from_millis(300);
        assert!(ks.record_escape(t2));
        assert!(ks.is_tripped());
    }
}
