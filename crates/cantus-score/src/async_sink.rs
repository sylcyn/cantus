//! Non-blocking background queue wrapper for any [`AuditSink`].
//!
//! Uses only `std::sync::mpsc::sync_channel` and one dedicated worker thread (zero external
//! async runtime bloat), keeping UI and main threads free of disk or network latency while
//! guaranteeing deterministic [`AsyncAuditSink::flush`] draining on shutdown.

#![cfg(not(target_arch = "wasm32"))]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::domain::SignedAuditEntry;
use crate::error::ScoreError;
use crate::sinks::AuditSink;

/// Queue saturation behavior for [`AsyncAuditSink`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum BackpressurePolicy {
    /// Waits for queue space or reports a disconnected worker. Successful enqueueing
    /// leaves delivery pending. Check [`AsyncAuditSink::flush`] for worker errors and
    /// use the underlying sink's durability guarantees when acknowledging an event.
    #[default]
    Block,
    /// Non-blocking burst mode: drops newly arriving entries when full and increments
    /// [`AsyncAuditSink::dropped_count`].
    DropNewest,
}

enum WorkerCommand {
    Write(Box<SignedAuditEntry>),
    Flush(mpsc::Sender<Result<(), ScoreError>>),
    Shutdown,
}

/// Non-blocking background [`AuditSink`] decorator wrapping any inner sink (e.g., `SqliteAuditSink`).
///
/// Dropping `AsyncAuditSink` automatically drains all queued entries before joining its worker thread.
pub struct AsyncAuditSink {
    tx: Mutex<Option<SyncSender<WorkerCommand>>>,
    policy: BackpressurePolicy,
    written: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl AsyncAuditSink {
    /// Wraps `inner` with a bounded background queue of `capacity` entries (`>= 1`).
    pub fn new(inner: Arc<dyn AuditSink>, capacity: usize, policy: BackpressurePolicy) -> Self {
        let cap = capacity.max(1);
        let (tx, rx) = mpsc::sync_channel::<WorkerCommand>(cap);
        let written = Arc::new(AtomicU64::new(0));
        let worker_written = Arc::clone(&written);

        let handle = thread::spawn(move || {
            let mut last_err: Option<ScoreError> = None;
            while let Ok(cmd) = rx.recv() {
                match cmd {
                    WorkerCommand::Write(entry) => match inner.write_entry(&entry) {
                        Ok(()) => {
                            worker_written.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => {
                            last_err = Some(e);
                        }
                    },
                    WorkerCommand::Flush(ack) => {
                        let res = last_err.take().map_or(Ok(()), Err);
                        let _ = ack.send(res);
                    }
                    WorkerCommand::Shutdown => break,
                }
            }
        });

        Self {
            tx: Mutex::new(Some(tx)),
            policy,
            written,
            dropped: Arc::new(AtomicU64::new(0)),
            worker: Mutex::new(Some(handle)),
        }
    }

    /// Returns the total number of entries durably written to the wrapped sink so far.
    pub fn written_count(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }

    /// Returns the number of entries dropped under [`BackpressurePolicy::DropNewest`].
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Blocks until every previously enqueued entry has been written to the wrapped sink,
    /// surfacing any background sink error.
    pub fn flush(&self) -> Result<(), ScoreError> {
        let sender = {
            let guard = self
                .tx
                .lock()
                .map_err(|_| ScoreError::Storage("async sink lock poisoned".to_owned()))?;
            guard.clone()
        };
        let Some(tx) = sender else {
            return Ok(());
        };
        let (ack_tx, ack_rx) = mpsc::channel();
        tx.send(WorkerCommand::Flush(ack_tx))
            .map_err(|_| ScoreError::Storage("async audit worker disconnected".to_owned()))?;
        ack_rx
            .recv()
            .map_err(|_| ScoreError::Storage("async audit flush interrupted".to_owned()))?
    }

    /// Gracefully flushes all queued entries and joins the background worker thread.
    pub fn close_and_flush(&self) -> Result<(), ScoreError> {
        let flush_res = self.flush();
        if let Ok(mut guard) = self.tx.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(WorkerCommand::Shutdown);
        }
        if let Ok(mut handle_guard) = self.worker.lock()
            && let Some(handle) = handle_guard.take()
        {
            let _ = handle.join();
        }
        flush_res
    }
}

impl AuditSink for AsyncAuditSink {
    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), ScoreError> {
        let sender = {
            let guard = self
                .tx
                .lock()
                .map_err(|_| ScoreError::Storage("async sink lock poisoned".to_owned()))?;
            guard.clone()
        };
        let Some(tx) = sender else {
            return Err(ScoreError::Storage("async audit sink is closed".to_owned()));
        };

        match self.policy {
            BackpressurePolicy::Block => tx
                .send(WorkerCommand::Write(Box::new(entry.clone())))
                .map_err(|_| ScoreError::Storage("async audit worker disconnected".to_owned())),
            BackpressurePolicy::DropNewest => {
                match tx.try_send(WorkerCommand::Write(Box::new(entry.clone()))) {
                    Ok(()) => Ok(()),
                    Err(TrySendError::Full(_)) => {
                        self.dropped.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    }
                    Err(TrySendError::Disconnected(_)) => Err(ScoreError::Storage(
                        "async audit worker disconnected".to_owned(),
                    )),
                }
            }
        }
    }
}

impl Drop for AsyncAuditSink {
    fn drop(&mut self) {
        let _ = self.close_and_flush();
    }
}
