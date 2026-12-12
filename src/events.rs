//! Events streamed from the engine to the UI (TUI or plain CLI).

use crate::finding::Finding;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Crawling,
    Checking,
    Done,
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    Phase(Phase),
    Info(String),
    Warn(String),
    CheckStarted(&'static str),
    CheckFinished(&'static str),
    Finding(Box<Finding>),
}

/// Cheap, cloneable sender. A sink without a receiver drops events.
#[derive(Debug, Clone, Default)]
pub struct EventSink {
    tx: Option<mpsc::UnboundedSender<ScanEvent>>,
}

impl EventSink {
    pub fn channel() -> (Self, mpsc::UnboundedReceiver<ScanEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (EventSink { tx: Some(tx) }, rx)
    }

    pub fn none() -> Self {
        EventSink { tx: None }
    }

    pub fn send(&self, ev: ScanEvent) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(ev);
        }
    }

    pub fn info(&self, msg: impl Into<String>) {
        self.send(ScanEvent::Info(msg.into()));
    }

    pub fn warn(&self, msg: impl Into<String>) {
        self.send(ScanEvent::Warn(msg.into()));
    }
}

/// Progress counters polled by the UI.
#[derive(Debug, Default)]
pub struct Progress {
    pub pages: AtomicU64,
    pub work_total: AtomicU64,
    pub work_done: AtomicU64,
}

impl Progress {
    pub fn add_work(&self, n: u64) {
        self.work_total.fetch_add(n, Ordering::Relaxed);
    }
    pub fn done(&self, n: u64) {
        self.work_done.fetch_add(n, Ordering::Relaxed);
    }
    pub fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.pages.load(Ordering::Relaxed),
            self.work_done.load(Ordering::Relaxed),
            self.work_total.load(Ordering::Relaxed),
        )
    }
}
