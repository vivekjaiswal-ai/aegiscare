use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// A cloneable stop signal shared by the service control handler, the Ctrl-C
/// handler, the IPC `Exit` command and the foreground scheduler loop.
///
/// Using a condvar means a stop request wakes the scheduler immediately even
/// while it is waiting up to 30 minutes for the next maintenance job.
#[derive(Debug, Clone, Default)]
pub struct StopHandle {
    inner: Arc<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    stopped: Mutex<bool>,
    changed: Condvar,
}

impl StopHandle {
    pub fn new() -> Self {
        Self::default()
    }

    /// Request shutdown. Idempotent and safe from any thread.
    pub fn request_stop(&self) {
        let mut stopped = self.inner.stopped.lock().unwrap_or_else(|e| e.into_inner());
        if !*stopped {
            *stopped = true;
            self.inner.changed.notify_all();
        }
    }

    pub fn is_stopped(&self) -> bool {
        *self.inner.stopped.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wait until stopped or the timeout elapses. Returns `true` when the
    /// service has been asked to stop.
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        if timeout.is_zero() {
            return self.is_stopped();
        }
        let stopped = self.inner.stopped.lock().unwrap_or_else(|e| e.into_inner());
        let (stopped, _) = self
            .inner
            .changed
            .wait_timeout_while(stopped, timeout, |stopped| !*stopped)
            .unwrap_or_else(|e| e.into_inner());
        *stopped
    }

    /// Block until a stop is requested.
    pub fn wait(&self) {
        let stopped = self.inner.stopped.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = self
            .inner
            .changed
            .wait_while(stopped, |stopped| !*stopped)
            .unwrap_or_else(|e| e.into_inner());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Instant;

    #[test]
    fn request_stop_wakes_a_waiter() {
        let stop = StopHandle::new();
        let waiter = stop.clone();
        let started = Instant::now();
        let handle = thread::spawn(move || {
            waiter.wait_timeout(Duration::from_secs(5));
            started.elapsed()
        });
        thread::sleep(Duration::from_millis(20));
        stop.request_stop();
        let elapsed = handle.join().unwrap();
        assert!(stop.is_stopped());
        assert!(elapsed < Duration::from_secs(1));
    }

    #[test]
    fn wait_timeout_reports_timeout_without_stop() {
        let stop = StopHandle::new();
        assert!(!stop.wait_timeout(Duration::from_millis(10)));
        assert!(!stop.is_stopped());
        stop.request_stop();
        assert!(stop.wait_timeout(Duration::from_secs(1)));
    }
}
