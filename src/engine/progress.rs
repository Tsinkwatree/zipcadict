//! Progress bar abstraction using `indicatif`.
//!
//! Provides a real-time terminal progress bar with:
//! - Tried / total count
//! - Speed (passwords per second)
//! - Elapsed time
//! - Estimated time remaining (ETA)

use indicatif::{ProgressBar, ProgressStyle};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A thread-safe progress tracker for cracking operations.
pub struct CrackProgress {
    bar: ProgressBar,
    tried: Arc<AtomicU64>,
    start_time: Instant,
    total: u64,
}

impl CrackProgress {
    /// Create a new progress tracker.
    pub fn new(total: u64) -> Self {
        let bar = ProgressBar::new(total);
        bar.set_style(
            ProgressStyle::default_bar()
                .template(
                    "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] \
                     {pos}/{len} ({percent}%) · {per_sec} · ETA: {eta}",
                )
                .unwrap()
                .progress_chars("#>-"),
        );

        Self {
            bar,
            tried: Arc::new(AtomicU64::new(0)),
            start_time: Instant::now(),
            total,
        }
    }

    /// Increment the tried count by `n`. Thread-safe.
    pub fn inc(&self, n: u64) {
        self.tried.fetch_add(n, Ordering::Relaxed);
        self.bar.inc(n);
    }

    /// Mark progress as complete (called when password is found).
    pub fn finish(&self) {
        self.bar.finish_and_clear();
    }

    /// Mark progress as failed (password not found after exhausting dict).
    pub fn finish_exhausted(&self) {
        self.bar.finish_with_message("字典耗尽，未找到密码");
    }

    /// Get current tried count.
    pub fn tried(&self) -> u64 {
        self.tried.load(Ordering::Relaxed)
    }

    /// Get total password count.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Get elapsed wall-clock time.
    pub fn elapsed(&self) -> Duration {
        self.start_time.elapsed()
    }

    /// Calculate cracking speed in passwords per second.
    pub fn speed(&self) -> f64 {
        let elapsed_secs = self.start_time.elapsed().as_secs_f64();
        if elapsed_secs > 0.0 {
            self.tried() as f64 / elapsed_secs
        } else {
            0.0
        }
    }
}
